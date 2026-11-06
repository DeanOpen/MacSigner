# OpenSC cho USB token Viettel-CA V5 trên macOS

Thư mục này chứa bản vá cho [OpenSC](https://github.com/OpenSC/OpenSC) 0.27.1 và script dựng module PKCS#11 `opensc-pkcs11.so` để MacSigner đọc và dùng USB token **Viettel-CA đời V5** (chip Feitian ePass2003, bố cục tệp riêng của nhà cung cấp) trên Mac Apple silicon, không cần bộ cài của hãng.

Đây không phải bộ kết nối chính thức của Viettel-CA hay Feitian, cũng không do dự án OpenSC phát hành hoặc xác nhận.

## Vì sao cần bản vá

OpenSC gốc nhận chip ePass2003 nhưng chỉ hiểu bố cục PKCS#15 chuẩn. Token Viettel-CA V5 không có cấu trúc PKCS#15; chứng thư, khóa công khai và siêu dữ liệu khóa riêng nằm trong các tệp làm việc của DF `2003` ("ENTERSAFE-ESPK"). Bản vá gồm bốn phần:

| Tệp | Thay đổi |
| --- | --- |
| `src/libopensc/pkcs15-feitian.c` (mới) | Bộ giả lập PKCS#15 `feitian`, đọc các tệp EF trong DF `2003`: chứng thư (class 1), khóa công khai (class 2) và siêu dữ liệu khóa riêng (class 3), ghép chứng thư với khóa theo modulus và `CKA_ID`. Chỉ đọc, không ghi thẻ và không thử PIN. Chỉ chạy khi thẻ là ePass2003 và có tệp nhãn `0x2440`; thẻ khác trả `WRONG_CARD` để các bộ giả lập khác xử lý. PIN người dùng là khóa ngoài tham chiếu 1 trong DF `2003` |
| `src/libopensc/pkcs15-syn.c`, `pkcs15-syn.h` | Đăng ký bộ giả lập `feitian` (`pkcs15-feitian.c` được `#include` từ `pkcs15-syn.c`) |
| `src/libopensc/card-epass2003.c` | (1) Tệp khóa riêng ẩn `0xA020`/`0xA0C0` (khóa công khai tương ứng ở `0x8000`/`0x80A0`) được xử lý như tệp khóa riêng của ePass2003 (SELECT không được phép, dùng FCI giả). (2) Nhớ DF đang chọn để chọn tệp khóa không chọn lại MF, vì chọn lại MF làm mất trạng thái bảo mật của PIN vừa xác thực. (3) Tệp khóa dùng khi ký lấy từ đường dẫn đối tượng thay vì suy từ số tham chiếu khóa |

Chi tiết nằm trong chú thích của [`opensc-viettel.patch`](opensc-viettel.patch).

## Thông tin thẻ đã quan sát

- ATR `3b9f9581 31fe9f00 66465305 01001171 df000038 00002b`; đầu đọc báo tên `FT ePass2003Auto`.
- DF `2003` "ENTERSAFE-ESPK"; PIN người dùng là khóa ngoài tham chiếu 1 trong DF này.
- Khóa riêng nằm trong tệp ẩn `0xA020`/`0xA0C0`; khóa công khai ở `0x8000`/`0x80A0`.
- Chứng thư là RSA-1024; ký RSA PKCS#1 v1.5 với SHA-1 và SHA-256 chạy được.

## Phiên bản gốc và mã kiểm tra

| Thành phần | Phiên bản | SHA-256 |
| --- | --- | --- |
| OpenSC | 0.27.1 ([tải](https://github.com/OpenSC/OpenSC/releases/download/0.27.1/opensc-0.27.1.tar.gz)) | `976f4a23eaf3397a1a2c3a7aac80bf971a8c3d829c9a79f06145bfaeeae5eca7` |
| OpenSSL, liên kết tĩnh | 3.5.9 ([tải](https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz)) | `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a` |
| `opensc-viettel.patch` | áp dụng sạch bằng `patch -p1` lên OpenSC 0.27.1 | `ac93247363b96fbfa6087785299a152bee019a2d0e4dece351b6b73ab1e7c1e4` |

Script từ chối chạy nếu mã kiểm tra của tệp nguồn không khớp.

## Giấy phép

OpenSC là phần mềm **LGPL-2.1-or-later**. `opensc-viettel.patch` là tác phẩm phái sinh từ mã OpenSC và được cấp theo cùng giấy phép đó; module dựng ra (`opensc-pkcs11.so`, `libopensc.13.dylib`) cũng là LGPL-2.1. Phần còn lại của MacSigner theo Apache-2.0 và chỉ nạp module này qua `dlopen` như mọi module PKCS#11 khác.

Khi phân phối module (kể cả đóng vào ứng dụng), phải kèm theo văn bản giấy phép LGPL và cách lấy mã nguồn tương ứng. Script đã tạo sẵn `LICENSE-OpenSC.txt`, `SOURCE.txt` và bản vá trong thư mục kết quả. OpenSSL (Apache-2.0) được liên kết tĩnh. Muốn thay thế thư viện này người dùng chỉ cần dựng lại bằng script này, nên nghĩa vụ tái liên kết của LGPL vẫn đáp ứng được.

## Dựng lại

Cần macOS với Xcode command line tools (`cc`, `make`, `patch`, `install_name_tool`, `codesign`, `lipo`) và kết nối mạng, hoặc thư mục `SOURCES_DIR` có sẵn hai tệp nguồn. Không cần pkg-config, autoconf hay automake (gói phát hành của OpenSC đã có `configure`). Không cài gì vào hệ thống.

```bash
# Apple silicon (mặc định)
third_party/opensc-viettel/build-opensc-macos.sh

# Hoặc tùy chọn
ARCHS="arm64 x86_64" OUT_DIR=/tmp/opensc-uni SOURCES_DIR=~/Downloads third_party/opensc-viettel/build-opensc-macos.sh
```

Biến môi trường: `ARCHS`, `OUT_DIR` (mặc định `./out/opensc`, phải trống), `WORK_DIR`, `SOURCES_DIR`, `SIGN_IDENTITY` (mặc định `-`, ký ad hoc), `EVIDENCE`, `MACOSX_DEPLOYMENT_TARGET` (mặc định 11.0), `JOBS`. Xem đầu script.

Script tải và kiểm tra nguồn, dựng OpenSSL tĩnh riêng, áp dụng bản vá, dựng OpenSC, rồi ghi vào `OUT_DIR`:

- `opensc-pkcs11.so` và `libopensc.13.dylib`, đường dẫn thư viện đổi thành `@loader_path/libopensc.13.dylib` nên chép đi đâu cũng nạp được; chỉ còn phụ thuộc thư viện hệ thống. Script dùng `-headerpad_max_install_names` để `install_name_tool` đủ chỗ ghi đường dẫn mới, rồi ký lại vì đổi đường dẫn làm mất chữ ký (chip Apple không chạy mã chưa ký).
- `LICENSE-OpenSC.txt`, `SOURCE.txt`, `opensc-viettel.patch`: tài liệu LGPL đi kèm.
- `token-connectors.json`: manifest có SHA-256 các tệp trên, dùng với `scripts/prepare-token-bundle.mjs`.

Không đưa `pkcs11-spy.so`, `onepin-opensc-pkcs11.so` hay `libsmm-local` vào kết quả: đó là bản sao hoặc công cụ gỡ lỗi, MacSigner sẽ liệt kê token hai lần nếu thấy chúng.

Kết quả dựng không giống từng byte giữa các lần (chữ ký, dấu thời gian), nên manifest tính SHA-256 sau khi dựng và ký. Chữ ký ad hoc không dùng để công chứng (notarize); bản phát hành cần `SIGN_IDENTITY="Developer ID Application: ..."`.

## Dùng với MacSigner

Cách nào cũng không cần đặt `MACSIGNER_PKCS11_MODULES`:

1. **Portable:** chép thư mục kết quả thành `pkcs11/opensc/` cạnh tệp thực thi `macsigner`. MacSigner tìm thấy `opensc-pkcs11.so` theo tên và theo ký hiệu `C_GetFunctionList`.
2. **Cài hệ thống:** chép vào `/Library/OpenSC/lib/` (đường dẫn có trong `src/token/data/token-modules.json`), giữ `libopensc.13.dylib` cạnh nó.
3. **Đóng vào ứng dụng:** xem [packaging/TOKEN-BUNDLES.md](../../packaging/TOKEN-BUNDLES.md); module nằm trong `Contents/Resources/pkcs11/opensc/<kiến-trúc>/`. Bản dựng không có module vẫn chạy bình thường.

Kiểm tra không cần PIN: `macsigner esign token-diagnostics` cần báo `certificate_count` bằng số chứng thư trên token.

## Cảnh báo PIN

- **Gõ PIN bằng bàn phím ABC (tiếng Anh).** Bộ gõ tiếng Việt (Telex/VNI) có thể biến PIN 8 ký tự thành 9 byte, token coi là PIN sai và **mất một lần thử**.
- Token khóa khi nhập sai PIN nhiều lần liên tiếp; mở khóa phải làm với nhà cung cấp. Đừng thử PIN đoán.
- Các lệnh dò/liệt kê chứng thư của MacSigner không đăng nhập và không dùng PIN.

## Giới hạn đã biết

- Chỉ kiểm chứng với **một** token V5 (Feitian ePass2003, bố cục DF `2003`), macOS Apple silicon: MacSigner liệt kê hai chứng thư; một PDF ký qua giao diện MacSigner có chữ ký được `openssl cms -verify` xác nhận. Chưa thử đời V0–V4/V6, ePass2003 của hãng khác, macOS khác, cổng thuế điện tử hay Windows/Linux.
- Mới thử RSA-1024 với SHA-1/SHA-256. ECDSA và RSA-PSS không hỗ trợ.
- Liệt kê token mất khoảng 6 giây (nhiều lượt trao đổi bảo mật với thẻ), `token-diagnostics` khoảng 12 giây. MacSigner đặt giới hạn mỗi lần dò 30 giây.
- Bộ giả lập đọc theo bố cục quan sát được trên một token. Tối đa 8 chứng thư và 8 khóa, mỗi tệp nhỏ hơn 4 KiB; thẻ có bố cục khác thì bị bỏ qua.
- Mặc định dựng arm64. `ARCHS="arm64 x86_64"` tạo bản universal để đi cùng bản MacSigner universal; bản universal đã nạp và đọc được hai chứng thư bằng lát cắt arm64; lát cắt x86_64 chỉ dựng chéo, chưa chạy thử trên Mac Intel.
- Bản dựng chưa công chứng; macOS có thể chặn tệp tải về nếu không ký bằng Developer ID.
- Nếu máy cũng cài OpenSC gốc, MacSigner dò cả hai module; OpenSC gốc không nhận token này.
