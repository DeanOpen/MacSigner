//! XMLDSig for the GDT portal (`HubClient/signxml`): an enveloped-by-reference signature
//! with a signing time, canonicalised with Canonical XML 1.0 (without comments) and signed
//! with RSA-SHA256. The layout follows a declaration signed by the Windows plugin.
//!
//! The signature is inserted into the original text, so the rest of the file keeps its bytes.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use roxmltree::{Document, Node, NodeType};
use rsa::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Signs the elements named `data_tags` and puts the signature at `path` (`Root/Child/...`).
/// `sign` returns the RSA-SHA256 signature of the bytes it is given.
pub fn sign(
    xml: &str,
    data_tags: &[String],
    path: &str,
    certificate: &[u8],
    signing_time: &str,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<String> {
    let document = Document::parse(xml).context("Tệp XML không hợp lệ")?;
    ensure!(!data_tags.is_empty(), "Thiếu tên thẻ cần ký (dataBV)");

    let mut references = String::new();
    for tag in data_tags {
        let mut found = document
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == tag);
        let node = found
            .next()
            .with_context(|| format!("Không tìm thấy thẻ {tag} trong tệp XML"))?;
        ensure!(found.next().is_none(), "Có nhiều thẻ {tag} trong tệp XML");
        let id = id_of(node).with_context(|| format!("Thẻ {tag} không có thuộc tính id"))?;
        references.push_str(&reference(id, &canonical(xml, node)?));
    }

    let time_id = format!("SigningTime-{}", random_hex());
    let signature_id = format!("NBan-{}", random_hex());
    let object = format!(
        "<Object Id=\"{time_id}\"><SignatureProperties>\
         <SignatureProperty Target=\"signatureProperties\">\
         <SigningTime>{signing_time}</SigningTime>\
         </SignatureProperty></SignatureProperties></Object>"
    );
    let subject = subject_name(certificate)?;
    let certificate = STANDARD.encode(certificate);
    // The digests and the signature depend on the namespaces in scope where the signature
    // ends up, so build it in place first and canonicalise it there.
    let build = |time_digest: &str, value: &str| {
        format!(
            "<Signature xmlns=\"{DSIG}\" Id=\"{signature_id}\"><SignedInfo>\
             <CanonicalizationMethod Algorithm=\"{C14N}\"/>\
             <SignatureMethod Algorithm=\"{RSA_SHA256}\"/>\
             {references}{time_reference}\
             </SignedInfo><SignatureValue>{value}</SignatureValue>\
             <KeyInfo><X509Data><X509SubjectName>{subject}</X509SubjectName>\
             <X509Certificate>{certificate}</X509Certificate></X509Data></KeyInfo>\
             {object}</Signature>",
            time_reference = reference_with(&time_id, time_digest),
        )
    };

    let draft = insert(xml, &document, path, &build("", ""))?;
    let time_digest = STANDARD.encode(Sha256::digest(canonical_in(
        &draft,
        &signature_id,
        "Object",
    )?));
    let draft = insert(xml, &document, path, &build(&time_digest, ""))?;
    let signed_info = canonical_in(&draft, &signature_id, "SignedInfo")?;
    let value = STANDARD.encode(sign(&signed_info)?);
    insert(xml, &document, path, &build(&time_digest, &value))
}

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn id_of<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.namespace().is_none() && matches!(a.name(), "id" | "Id" | "ID"))
        .map(|a| a.value())
}

fn reference(id: &str, data: &[u8]) -> String {
    reference_with(id, &STANDARD.encode(Sha256::digest(data)))
}

fn reference_with(id: &str, digest: &str) -> String {
    format!(
        "<Reference URI=\"#{}\"><DigestMethod Algorithm=\"{SHA256}\"/>\
         <DigestValue>{digest}</DigestValue></Reference>",
        escape_attribute(id)
    )
}

/// Canonical form of the child `name` of the signature with `signature_id`.
fn canonical_in(xml: &str, signature_id: &str, name: &str) -> Result<Vec<u8>> {
    let document = Document::parse(xml).context("Không tạo được chữ ký XML")?;
    let node = document
        .descendants()
        .find(|n| n.has_tag_name((DSIG, "Signature")) && n.attribute("Id") == Some(signature_id))
        .and_then(|s| s.children().find(|c| c.has_tag_name((DSIG, name))))
        .with_context(|| format!("Thiếu {name} trong chữ ký"))?;
    canonical(xml, node)
}

/// Inserts `signature` as the last child of the element at `path`, creating the last
/// element of the path when it does not exist yet.
fn insert(xml: &str, document: &Document, path: &str, signature: &str) -> Result<String> {
    let names: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    ensure!(!names.is_empty(), "Thiếu vị trí đặt chữ ký (cks)");
    let mut node = document.root_element();
    ensure!(
        node.tag_name().name() == names[0],
        "Thẻ gốc của tệp XML không phải {}",
        names[0]
    );
    let mut missing = None;
    for (index, name) in names.iter().enumerate().skip(1) {
        match node
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == *name)
        {
            Some(child) => node = child,
            None if index == names.len() - 1 => missing = Some(*name),
            None => bail!("Không tìm thấy thẻ {name} trong tệp XML"),
        }
    }

    let range = node.range();
    let element = &xml[range.clone()];
    let qualified = qualified_name(element);
    // A new element takes the parent's prefix, so it stays in the parent's namespace.
    let content = match missing {
        Some(name) => {
            let prefix = qualified
                .split_once(':')
                .map_or(String::new(), |(p, _)| format!("{p}:"));
            format!("<{prefix}{name}>{signature}</{prefix}{name}>")
        }
        None => signature.to_owned(),
    };
    let mut output = String::with_capacity(xml.len() + content.len() + 64);
    if element.ends_with("/>") {
        output.push_str(&xml[..range.end - 2]);
        output.push('>');
        output.push_str(&content);
        output.push_str(&format!("</{qualified}>"));
        output.push_str(&xml[range.end..]);
    } else {
        let close = range.start + element.rfind("</").context("Thẻ XML không đóng")?;
        output.push_str(&xml[..close]);
        output.push_str(&content);
        output.push_str(&xml[close..]);
    }
    Ok(output)
}

fn qualified_name(element: &str) -> &str {
    let name = element.strip_prefix('<').unwrap_or(element);
    let end = name
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .unwrap_or(name.len());
    &name[..end]
}

/// Canonical XML 1.0 of the subtree at `apex`.
fn canonical(xml: &str, apex: Node) -> Result<Vec<u8>> {
    ensure!(
        apex.ancestors()
            .all(|n| n.attributes().all(|a| a.namespace() != Some(XML_NS))),
        "Tệp XML dùng thuộc tính xml:*, chưa được hỗ trợ"
    );
    let mut output = String::new();
    write_node(xml, apex, None, &mut output);
    Ok(output.into_bytes())
}

/// In-scope namespaces as (prefix, uri), the default namespace having the prefix "".
fn namespaces<'a>(node: Node<'a, '_>) -> Vec<(&'a str, &'a str)> {
    let mut all: Vec<_> = node
        .namespaces()
        .filter(|n| n.name() != Some("xml"))
        .map(|n| (n.name().unwrap_or(""), n.uri()))
        .collect();
    all.sort_unstable();
    all
}

fn write_node(xml: &str, node: Node, parent: Option<Node>, output: &mut String) {
    match node.node_type() {
        NodeType::Text => {
            for c in node.text().unwrap_or("").chars() {
                match c {
                    '&' => output.push_str("&amp;"),
                    '<' => output.push_str("&lt;"),
                    '>' => output.push_str("&gt;"),
                    '\r' => output.push_str("&#xD;"),
                    c => output.push(c),
                }
            }
        }
        NodeType::PI => {
            if let Some(pi) = node.pi() {
                output.push_str("<?");
                output.push_str(pi.target);
                if let Some(value) = pi.value {
                    output.push(' ');
                    output.push_str(value);
                }
                output.push_str("?>");
            }
        }
        NodeType::Element => {
            let source = &xml[node.range()];
            let name = qualified_name(source);
            output.push('<');
            output.push_str(name);
            let inherited = parent.map(namespaces).unwrap_or_default();
            let current = namespaces(node);
            // xmlns="" only when it undoes a default namespace written by an ancestor.
            if inherited.iter().any(|(p, u)| p.is_empty() && !u.is_empty())
                && !current.iter().any(|(p, u)| p.is_empty() && !u.is_empty())
            {
                output.push_str(" xmlns=\"\"");
            }
            for &(prefix, uri) in &current {
                if inherited.contains(&(prefix, uri)) || (prefix.is_empty() && uri.is_empty()) {
                    continue;
                }
                output.push_str(" xmlns");
                if !prefix.is_empty() {
                    output.push(':');
                    output.push_str(prefix);
                }
                output.push_str(&format!("=\"{}\"", escape_attribute(uri)));
            }
            let mut attributes: Vec<_> = node.attributes().collect();
            attributes.sort_unstable_by_key(|a| (a.namespace().unwrap_or(""), a.name()));
            for attribute in attributes {
                output.push(' ');
                output.push_str(qualified_name_of_attribute(xml, &attribute));
                output.push_str(&format!("=\"{}\"", escape_attribute(attribute.value())));
            }
            output.push('>');
            for child in node.children() {
                write_node(xml, child, Some(node), output);
            }
            output.push_str("</");
            output.push_str(name);
            output.push('>');
        }
        NodeType::Root | NodeType::Comment => {}
    }
}

fn qualified_name_of_attribute<'a>(xml: &'a str, attribute: &roxmltree::Attribute) -> &'a str {
    xml[attribute.range_qname()].trim()
}

fn escape_attribute(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
    out
}

/// Subject as Java's `X500Principal.getName()` writes it (RFC 2253, last RDN first, unknown
/// attribute types as dotted OIDs with a DER hex value), escaped for use as XML text.
fn subject_name(der: &[u8]) -> Result<String> {
    let (_, certificate) =
        X509Certificate::from_der(der).map_err(|e| anyhow::anyhow!("X.509: {e}"))?;
    let mut rdns = Vec::new();
    for rdn in certificate.subject().iter_rdn() {
        let mut parts = Vec::new();
        for attribute in rdn.iter() {
            let oid = attribute.attr_type().to_id_string();
            let keyword = match oid.as_str() {
                "2.5.4.3" => Some("CN"),
                "2.5.4.6" => Some("C"),
                "2.5.4.7" => Some("L"),
                "2.5.4.8" => Some("ST"),
                "2.5.4.9" => Some("STREET"),
                "2.5.4.10" => Some("O"),
                "2.5.4.11" => Some("OU"),
                "0.9.2342.19200300.100.1.1" => Some("UID"),
                "0.9.2342.19200300.100.1.25" => Some("DC"),
                _ => None,
            };
            parts.push(match keyword {
                Some(keyword) => {
                    let value = attribute
                        .as_str()
                        .map_err(|e| anyhow::anyhow!("X.509 subject: {e}"))?;
                    format!("{keyword}={}", escape_name(value))
                }
                None => {
                    let value = attribute.attr_value();
                    let data: &[u8] = value.as_bytes();
                    // Subject strings are short; one length byte is enough.
                    ensure!(data.len() < 128, "Tên chủ thể chứng thư quá dài");
                    format!(
                        "{oid}=#{:02x}{:02x}{}",
                        value.tag().0,
                        data.len(),
                        hex::encode(data)
                    )
                }
            });
        }
        rdns.push(parts.join("+"));
    }
    rdns.reverse();
    Ok(rdns
        .join(",")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;"))
}

fn escape_name(value: &str) -> String {
    let count = value.chars().count();
    let mut out = String::with_capacity(value.len());
    for (i, c) in value.chars().enumerate() {
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (i == 0 && matches!(c, ' ' | '#'))
            || (i + 1 == count && c == ' ')
        {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_of(xml: &str, name: &str) -> String {
        let document = Document::parse(xml).unwrap();
        let node = document
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == name)
            .unwrap();
        String::from_utf8(canonical(xml, node).unwrap()).unwrap()
    }

    #[test]
    fn canonicalises_a_subtree() {
        let xml = "<a xmlns=\"urn:a\" xmlns:x=\"urn:x\"><!-- c --><b  z=\"2\" id='1' x:y=\"&quot;\">\r\n <e/>&gt;</b></a>";
        assert_eq!(
            canonical_of(xml, "b"),
            "<b xmlns=\"urn:a\" xmlns:x=\"urn:x\" id=\"1\" z=\"2\" x:y=\"&quot;\">\n <e></e>&gt;</b>"
        );
    }

    #[test]
    fn inserts_into_a_missing_or_empty_element() {
        for xml in ["<r><d id=\"1\"/>\r\n</r>", "<r><d id=\"1\"/><s /></r>"] {
            let document = Document::parse(xml).unwrap();
            let signed = insert(xml, &document, "r/s", "<g/>").unwrap();
            assert!(signed.contains("<g/></s"), "{signed}");
            Document::parse(&signed).unwrap();
        }
    }
}
