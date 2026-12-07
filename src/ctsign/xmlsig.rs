//! `HubClient/signxml`: Thông tư 78 / CTSigningHub XMLDSig.
//!
//! The original plugin signs with .NET `SignedXml`: inclusive canonicalization
//! (no comments), RSA-SHA256, an `Id` reference to `dataBV[0]`, and a second
//! reference to a `SigningTime` object. The signature is inserted under `cks`
//! (`container/signer`). This is not the eSigner NTDT profile.
use crate::ctsign::certificate;
use crate::esign::online::Algorithm;
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use xml_sec::c14n::{C14nAlgorithm, C14nMode, canonicalize};
use xml_sec::{Document, Node};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

pub struct SignXmlParts<'a> {
    pub xml: &'a str,
    pub tag_sign: &'a str,
    pub node_signature: &'a str,
    pub tag_signer: &'a str,
    pub cert_der: &'a [u8],
}

/// Returns the signed document (UTF-8 XML, not base64).
pub fn sign_tt78(
    parts: SignXmlParts<'_>,
    signer: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<String> {
    let SignXmlParts {
        xml,
        tag_sign,
        node_signature,
        tag_signer,
        cert_der,
    } = parts;
    if tag_sign.is_empty() || tag_signer.is_empty() {
        bail!("Thiếu dataBV hoặc cks");
    }
    let mut xml = xml.trim_start_matches('\u{feff}').to_owned();
    xml = ensure_sign_id(&xml, tag_sign)?;
    xml = ensure_signer(&xml, tag_sign, node_signature, tag_signer)?;
    let node_id = element_id(&xml, tag_sign)?;
    let sig_id = format!("{tag_signer}{node_id}");
    let object_id = format!("Object{sig_id}");
    let signed_at = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
    let object_xml = object_fragment(&object_id, &sig_id, &signed_at);

    let digest_target = c14n_id(&xml, &node_id).context("Không chuẩn hóa được vùng ký")?;
    let digest1 = STANDARD.encode(Sha256::digest(&digest_target));

    let probe = insert_signature(
        &xml,
        node_signature,
        tag_signer,
        &format!("<Signature xmlns=\"{DS}\" Id=\"{sig_id}\">{object_xml}</Signature>"),
    )?;
    let digest_object = c14n_id(&probe, &object_id).context("Không chuẩn hóa được SigningTime")?;
    let digest2 = STANDARD.encode(Sha256::digest(&digest_object));

    let signed_info = signed_info(&node_id, &digest1, &object_id, &digest2);
    let with_info = insert_signature(
        &xml,
        node_signature,
        tag_signer,
        &format!(
            "<Signature xmlns=\"{DS}\" Id=\"{sig_id}\">{signed_info}<SignatureValue></SignatureValue>{object_xml}</Signature>"
        ),
    )?;
    let info_bytes =
        c14n_local(&with_info, "SignedInfo").context("Không chuẩn hóa được SignedInfo")?;
    let signature = signer(&info_bytes)?;
    if signature.is_empty() {
        bail!("Token trả về chữ ký rỗng");
    }
    let subject = xml_escape(&certificate::describe(cert_der)?.subject);
    let cert_b64 = STANDARD.encode(cert_der);
    let signature_xml = format!(
        "<Signature xmlns=\"{DS}\" Id=\"{sig_id}\">{signed_info}<SignatureValue>{}</SignatureValue><KeyInfo><X509Data><X509SubjectName>{subject}</X509SubjectName><X509Certificate>{cert_b64}</X509Certificate></X509Data></KeyInfo>{object_xml}</Signature>",
        STANDARD.encode(&signature)
    );
    let signed = insert_signature(&xml, node_signature, tag_signer, &signature_xml)?;
    verify_document(&signed, cert_der, &info_bytes)?;
    Ok(signed)
}

fn verify_document(xml: &str, cert_der: &[u8], signed_info: &[u8]) -> Result<()> {
    let again = c14n_local(xml, "SignedInfo")?;
    if again != signed_info {
        bail!("SignedInfo sau khi gắn chữ ký không khớp bản đã ký");
    }
    let doc = parse(xml)?;
    let value = doc
        .root_element()
        .descendants()
        .find(|node| node.is_element() && node.has_tag_name("SignatureValue"))
        .and_then(|node| node.text())
        .context("Thiếu SignatureValue")?;
    let bytes = STANDARD
        .decode(value.trim())
        .context("SignatureValue không phải base64")?;
    let digest = Sha256::digest(signed_info);
    certificate::public_key(cert_der)?
        .verify(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest, &bytes)
        .context("Chữ ký XML không kiểm tra được")?;
    let _ = Algorithm::Sha256Rsa;
    Ok(())
}

fn signed_info(node_id: &str, digest1: &str, object_id: &str, digest2: &str) -> String {
    format!(
        "<SignedInfo><CanonicalizationMethod Algorithm=\"{C14N}\"></CanonicalizationMethod><SignatureMethod Algorithm=\"{RSA_SHA256}\"></SignatureMethod>{ref1}{ref2}</SignedInfo>",
        ref1 = reference(&format!("#{node_id}"), digest1),
        ref2 = reference(&format!("#{object_id}"), digest2),
    )
}

fn reference(uri: &str, digest: &str) -> String {
    format!(
        "<Reference URI=\"{uri}\"><Transforms><Transform Algorithm=\"{C14N}\"></Transform></Transforms><DigestMethod Algorithm=\"{SHA256}\"></DigestMethod><DigestValue>{digest}</DigestValue></Reference>"
    )
}

fn object_fragment(object_id: &str, sig_id: &str, signed_at: &str) -> String {
    format!(
        "<Object Id=\"{object_id}\"><SignatureProperties xmlns=\"\"><SignatureProperty Id=\"SignatureProperty-{sig_id}\" Target=\"#{sig_id}\"><SigningTime>{signed_at}</SigningTime></SignatureProperty></SignatureProperties></Object>"
    )
}

fn ensure_sign_id(xml: &str, tag_sign: &str) -> Result<String> {
    let doc = parse(xml)?;
    let node =
        first_local(&doc, tag_sign).with_context(|| format!("Không tìm thấy thẻ {tag_sign}"))?;
    let existing = id_of(node);
    if let Some(id) = existing {
        if id_count(&doc, &id) > 1 {
            return set_id_attr(xml, node.range(), "ID-NODETOSIGN-XML");
        }
        return Ok(xml.to_owned());
    }
    add_id_attr(xml, node.range(), "ID-NODETOSIGN")
}

fn ensure_signer(
    xml: &str,
    tag_sign: &str,
    node_signature: &str,
    tag_signer: &str,
) -> Result<String> {
    let doc = parse(xml)?;
    let target =
        first_local(&doc, tag_sign).with_context(|| format!("Không tìm thấy thẻ {tag_sign}"))?;
    if node_signature.is_empty() {
        if first_local(&doc, tag_signer).is_some() {
            return Ok(xml.to_owned());
        }
        bail!("Không tìm thấy thẻ {tag_signer} để gắn chữ ký");
    }
    if let Some(container) = first_local(&doc, node_signature) {
        let has_child = container
            .children()
            .any(|child| child.is_element() && child.has_tag_name(tag_signer));
        if has_child {
            return Ok(xml.to_owned());
        }
        return insert_into(
            xml,
            container.range(),
            &format!("<{tag_signer}></{tag_signer}>"),
        );
    }
    let parent = target
        .parent_element()
        .context("Không có nút cha để tạo chỗ gắn chữ ký")?;
    insert_into(
        xml,
        parent.range(),
        &format!("<{node_signature}><{tag_signer}></{tag_signer}></{node_signature}>"),
    )
}

fn element_id(xml: &str, tag_sign: &str) -> Result<String> {
    let doc = parse(xml)?;
    let node = first_local(&doc, tag_sign).context("Không tìm thấy vùng ký")?;
    id_of(node).context("Vùng ký không có Id")
}

fn id_of(node: Node) -> Option<String> {
    for name in ["Id", "id", "ID", "iD"] {
        if let Some(value) = node.attribute(name)
            && !value.is_empty()
        {
            return Some(value.to_owned());
        }
    }
    None
}

fn id_count(doc: &Document, id: &str) -> usize {
    doc.root_element()
        .descendants()
        .filter(|node| node.is_element() && id_of(*node).as_deref() == Some(id))
        .count()
}

fn c14n_id(xml: &str, id: &str) -> Result<Vec<u8>> {
    let doc = parse(xml)?;
    let node = doc
        .root_element()
        .descendants()
        .find(|node| node.is_element() && id_of(*node).as_deref() == Some(id))
        .with_context(|| format!("Không tìm thấy Id {id}"))?;
    c14n_node(&doc, node)
}

fn c14n_local(xml: &str, local: &str) -> Result<Vec<u8>> {
    let doc = parse(xml)?;
    let node = first_local(&doc, local).with_context(|| format!("Không tìm thấy {local}"))?;
    c14n_node(&doc, node)
}

fn c14n_node(doc: &Document, node: Node) -> Result<Vec<u8>> {
    let id = node.id();
    let algo = C14nAlgorithm::new(C14nMode::Inclusive1_0, false);
    let mut out = Vec::new();
    canonicalize(
        doc,
        Some(&|candidate: Node| candidate.ancestors().any(|ancestor| ancestor.id() == id)),
        &algo,
        &mut out,
    )
    .map_err(|error| anyhow::anyhow!("C14N: {error}"))?;
    if out.is_empty() {
        bail!("C14N rỗng");
    }
    Ok(out)
}

fn insert_signature(
    xml: &str,
    node_signature: &str,
    tag_signer: &str,
    signature: &str,
) -> Result<String> {
    let doc = parse(xml)?;
    let signer = signer_node(&doc, node_signature, tag_signer)?;
    insert_into(xml, signer.range(), signature)
}

fn signer_node<'a>(
    doc: &'a Document<'a>,
    node_signature: &str,
    tag_signer: &str,
) -> Result<Node<'a, 'a>> {
    if !node_signature.is_empty()
        && let Some(container) = first_local(doc, node_signature)
        && let Some(child) = container
            .children()
            .find(|child| child.is_element() && child.has_tag_name(tag_signer))
    {
        return Ok(child);
    }
    first_local(doc, tag_signer).with_context(|| format!("Không tìm thấy thẻ {tag_signer}"))
}

fn insert_into(xml: &str, range: std::ops::Range<usize>, child: &str) -> Result<String> {
    let slice = xml.get(range.clone()).context("Vùng XML không hợp lệ")?;
    let end = start_tag_end(slice).context("Thẻ XML không đóng")?;
    let head = &slice[..end];
    let mut out = String::with_capacity(xml.len() + child.len());
    out.push_str(&xml[..range.start]);
    if head.trim_end().ends_with('/') {
        let name = element_name(head)?;
        let cut = head.rfind('/').context("Thẻ rỗng không hợp lệ")?;
        out.push_str(head[..cut].trim_end());
        out.push('>');
        out.push_str(child);
        out.push_str("</");
        out.push_str(name);
        out.push('>');
    } else {
        let close = slice.rfind("</").context("Không tìm thấy thẻ đóng")?;
        out.push_str(&slice[..close]);
        out.push_str(child);
        out.push_str(&slice[close..]);
    }
    out.push_str(&xml[range.end..]);
    Ok(out)
}

fn add_id_attr(xml: &str, range: std::ops::Range<usize>, id: &str) -> Result<String> {
    let slice = xml.get(range.clone()).context("Vùng XML không hợp lệ")?;
    let end = start_tag_end(slice).context("Thẻ XML không đóng")?;
    let head = &slice[..end];
    let attr = format!(" Id=\"{id}\"");
    let mut out = String::with_capacity(xml.len() + attr.len() + 8);
    out.push_str(&xml[..range.start]);
    if head.trim_end().ends_with('/') {
        let name = element_name(head)?;
        let cut = head.rfind('/').context("Thẻ rỗng không hợp lệ")?;
        out.push_str(head[..cut].trim_end());
        out.push_str(&attr);
        out.push('>');
        out.push_str("</");
        out.push_str(name);
        out.push('>');
        out.push_str(&slice[end + 1..]);
    } else {
        out.push_str(head);
        out.push_str(&attr);
        out.push_str(&slice[end..]);
    }
    out.push_str(&xml[range.end..]);
    Ok(out)
}

fn set_id_attr(xml: &str, range: std::ops::Range<usize>, id: &str) -> Result<String> {
    let slice = xml.get(range.clone()).context("Vùng XML không hợp lệ")?;
    let end = start_tag_end(slice).context("Thẻ XML không đóng")?;
    let head = &slice[..end];
    let mut replaced = None;
    for name in ["Id", "id", "ID", "iD"] {
        let needle = format!("{name}=\"");
        if let Some(at) = head.find(&needle) {
            let value_at = at + needle.len();
            let rest = head[value_at..]
                .find('"')
                .map(|stop| value_at + stop)
                .context("Thuộc tính Id không đóng")?;
            let mut next = String::new();
            next.push_str(&head[..value_at]);
            next.push_str(id);
            next.push_str(&head[rest..]);
            replaced = Some(next);
            break;
        }
    }
    let head = replaced.context("Không sửa được Id")?;
    let mut out = String::new();
    out.push_str(&xml[..range.start]);
    out.push_str(&head);
    out.push_str(&slice[end..]);
    out.push_str(&xml[range.end..]);
    Ok(out)
}

fn element_name(head: &str) -> Result<&str> {
    head.trim_start_matches('<')
        .split_whitespace()
        .next()
        .map(|name| name.trim_end_matches('/'))
        .filter(|name| !name.is_empty())
        .context("Thẻ không có tên")
}

fn start_tag_end(slice: &str) -> Option<usize> {
    let mut quote = None;
    for (index, ch) in slice.char_indices() {
        match quote {
            Some(mark) if ch == mark => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(index),
            _ => {}
        }
    }
    None
}

fn first_local<'a>(doc: &'a Document<'a>, name: &str) -> Option<Node<'a, 'a>> {
    doc.root_element()
        .descendants()
        .find(|node| node.is_element() && node.has_tag_name(name))
}

fn parse(xml: &str) -> Result<Document<'_>> {
    Document::parse(xml).map_err(|error| anyhow::anyhow!("XML: {error}"))
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::{SignXmlParts, sign_tt78};
    use crate::ctsign::signing::Identity;
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;

    #[test]
    fn signs_invoice_shaped_xml_and_a_default_namespace() {
        let identity = Identity::software(
            include_bytes!("../../tests/fixtures/ctsign/certificate.der").to_vec(),
            RsaPrivateKey::from_pkcs8_pem(include_str!(
                "../../tests/fixtures/ctsign/private-key.fixture"
            ))
            .unwrap(),
        )
        .unwrap();
        for xml in [
            "<HDon><DLHDon><TTChung><PBan>2.0.0</PBan></TTChung></DLHDon><DSCKS><NBan></NBan></DSCKS></HDon>",
            "<HDon xmlns=\"http://laphoadon.gdt.gov.vn/2014/09/invoicexml/v1\"><DLHDon><TT>1</TT></DLHDon><DSCKS/></HDon>",
        ] {
            let signed = sign_tt78(
                SignXmlParts {
                    xml,
                    tag_sign: "DLHDon",
                    node_signature: "DSCKS",
                    tag_signer: "NBan",
                    cert_der: identity.der(),
                },
                |bytes| identity.sign(bytes, crate::esign::online::Algorithm::Sha256Rsa),
            )
            .unwrap();
            assert!(signed.contains("SignatureValue"));
            assert!(signed.contains("DLHDon"));
            assert!(signed.contains("NBan"));
        }
    }
}
