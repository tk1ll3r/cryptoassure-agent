# Chạy t3 trên một product thật đã được cho phép

Tài liệu này mô tả cách dùng t3 với một web/API service, một repo mã nguồn hoặc một bộ log export của product thật, ngoài lab CryptoVault. Ví dụ chạy được ngay là fixture `lab/productsim` (mục 9).

Bản build hiện tại chưa có ràng buộc. Thông tin cho phép (`engagement`) chỉ được ghi vào evidence và báo cáo, không dùng để chặn request nào. Trước khi chạy trên hệ thống của người khác, hãy viết ràng buộc vào các hook trong `src/t3agent/core/policy.py` (bảng ở mục 10).

## 1. Cần có trước khi bắt đầu

- Văn bản cho phép: ai là chủ sở hữu, host/repo/log nào trong phạm vi, khung giờ, môi trường, người liên hệ khi có sự cố.
- Một môi trường staging hoặc bản sao. Trên production chỉ nên chạy `--level passive`, hoặc `active` với `rate_limit_rps` thấp.
- Một tài khoản test riêng. Thu hồi hoặc đổi mật khẩu sau khi chạy, vì evidence lưu nguyên văn các token mẫu (chưa có redaction).
- Tùy loại product: URL service và tài liệu OpenAPI; đường dẫn repo hoặc URL git; file lock hoặc SBOM; log export (CloudTrail, auditd, k8s audit, Vault audit, JSONL của ứng dụng).

## 2. Tạo profile nháp

```bash
./t3 targets init shop-staging \
  --base-url https://staging.shop.example \
  --openapi /openapi.json \
  --source ~/repos/shop \
  --logs "~/exports/cloudtrail/*.json.gz" --logs ~/exports/app-audit.jsonl
```

Lệnh ghi `configs/targets/shop-staging.yaml`. Nó chỉ gửi một request (GET tài liệu OpenAPI). Từ OpenAPI, lệnh tìm:

- endpoint đăng nhập (POST có trường password) và trường token trong response;
- request cần xác thực dùng làm oracle JWT (ưu tiên `/me`, `/user`, `/profile`), JWKS nếu có;
- `health_path`;
- các trường response chứa giá trị bí mật để lấy mẫu: CSRF, reset token, API key, OTP, nonce, session.

Từ thư mục source, lệnh đếm ngôn ngữ và tìm lockfile (`requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `pom.xml`, `package-lock.json`, `yarn.lock`, `go.mod`, `bom.json`, `*.spdx.json`). Với từng file log, lệnh đoán định dạng từ bản ghi đầu tiên. JSONL lạ được gán `generic_jsonl` kèm `mapping` đoán theo tên khóa.

Sau đó sửa tay các chỗ `TODO`: `engagement`, lệnh `lifecycle.restart` (chỉ cần cho mức full) và các sampler mà OpenAPI không mô tả được. Ví dụ: cookie session, nonce nằm trong blob mã hóa. `configs/targets/_template.yaml` giải thích từng trường.

## 3. Credential

Profile chỉ chứa tên biến môi trường. Export giá trị trong terminal của bạn, không dán vào chat hay vào file:

```bash
export SHOP_USER=t3-tester SHOP_PASS='...'
export SHOP_EXPIRED_TOKEN='...'   # không bắt buộc: một token cũ đã hết hạn, để chạy DT-JWT-EXPIRED
```

Các kiểu xác thực được hỗ trợ: header tĩnh có `${ENV}`, bearer token (`token_env`), Basic, luồng đăng nhập (tự đăng nhập lại một lần khi gặp 401), OAuth2 client credentials, mTLS (`client_cert`/`client_key`), CA riêng (`ca_bundle`).

## 4. Kiểm tra kết nối

```bash
./t3 targets check shop-staging
```

Lệnh kiểm biến môi trường, thư mục source, SBOM, từng nguồn telemetry, file/lệnh log, TLS, health, đăng nhập, oracle JWT (có token phải được chấp nhận, không token phải bị từ chối), JWKS, và gửi hai request cho mỗi sampler. Lệnh chỉ in tên và hình dạng giá trị (JWT alg/kid, số byte, kiểu mã hóa), không in token hay mật khẩu. Nếu login đặt cookie mà profile chưa có sampler session, lệnh in sẵn đoạn YAML gợi ý. Nếu giá trị có tiền tố cố định (vd `psk_`), lệnh nhắc đặt `strip_prefix`. Trên productsim, lệnh gửi 12–15 request.

## 5. Xem trước rồi chạy theo mức

```bash
./t3 scan -t shop-staging --plan                 # in bảng test RUN/SKIP, lý do, số request ước tính; không gửi gì
./t3 scan -t shop-staging --level passive
./t3 scan -t shop-staging --level active         # mặc định cho mọi môi trường khác lab
./t3 scan -t shop-staging --level full --allow-state-change   # chỉ staging
```

| Mức | Gửi gì tới service | Test |
|---|---|---|
| passive | không gửi request nào tới endpoint ứng dụng (chỉ bắt tay TLS) | static, secrets, SBOM, DT-TLS-CERT, DT-LOG-SECRETS trên log có sẵn |
| active | đăng nhập, sampler, test JWT âm, API mã hóa nếu profile có ánh xạ | thêm DT-SAMPLE-*, DT-JWT-*, DT-AEAD-*, DT-NONCE-* |
| full | như active, cộng restart/rotation qua `lifecycle` | thêm DT-*-RESTART, DT-KEY-ROTATION |

Ở môi trường khác `lab`, test đổi trạng thái chỉ chạy khi có cả `--level full` và `--allow-state-change`. Test thiếu thứ nó cần (vd không có API mã hóa) được SKIP kèm lý do, và gate không cho PASS nếu yêu cầu trong `assurance.required` chưa được kiểm chứng. Tương tự, nếu repo có ngôn ngữ chưa có rule pack (hiện chỉ có Python, C, C++), gate trả CONDITIONAL kèm lý do "static analysis has no rule pack for X".

Sampler (`DT-SAMPLE-<ID>`) thu N giá trị và kiểm:

- độ dài so với chính sách theo loại (128 bit cho session/CSRF/reset/API key);
- trùng lặp so với cận birthday;
- tái tạo bằng `random.Random(unix_time)` trong cửa sổ lấy từ header `Date`;
- clone MT19937, LCG, `java.util.Random`;
- cấu trúc counter.

Với nonce, khi thấy lặp, t3 dùng plaintext đã biết để khôi phục plaintext khác qua C1 ⊕ C2 ⊕ P1. Test restart so sánh hai lần khởi động mới với nhau, nên vẫn bắt được counter bị reset dù lần khởi động trước đã cấp hàng nghìn nonce trước khi test bắt đầu.

## 6. Kết quả

- `reports/<run>.md` và `.html`: kết luận gate và lý do, mục phạm vi/engagement, số request theo status, bảng test đã chạy và test bị bỏ qua (kèm lý do), yêu cầu chưa được kiểm chứng, chi tiết finding.
- Finding chỉ có bằng chứng động được đặt tại endpoint (`POST https://…/api/login #csrf`). Verifier chỉ ghép finding động với finding tĩnh khi dòng code hoặc hàm bao quanh nhắc tới loại giá trị đó (`new_csrf_token`, `api_key`). Trường hợp còn lại, chỗ code nghi ngờ được ghi ở mục "Code có thể gây ra".
- `reports/<run>.sarif`: SARIF 2.1.0, mỗi weakness một rule `t3/<weakness>` có tag CWE và `security-severity`. Result có `partialFingerprints` để theo dõi qua các lần chạy. Result chỉ có bằng chứng động được neo vào dòng code nghi ngờ khi có, nếu không thì chỉ có `logicalLocations` (GitHub code scanning không hiển thị loại này).
- Evidence: `evidence/<run>/`, kiểm hash-chain bằng `./t3 runs verify <run>`.
- Exit code của `scan`: 0 khi PASS hoặc CONDITIONAL, 3 khi FAIL, 4 khi lỗi.

## 7. Sau khi team sửa

```bash
./t3 retest --run R20261210-160659-e6bc                         # cùng target
./t3 retest --run R20261210-160659-e6bc --target shop-staging-v2  # hoặc profile của bản đã sửa
```

`retest` chạy lại static và đúng những test động đã sinh ra finding đang mở, với cùng mức và cùng cờ `--allow-state-change` của lần chạy gốc. Mỗi finding cũ được gán `fixed`, `still_open` hoặc `not_reproduced` (không còn finding nhưng test quyết định chưa PASS); finding mới được gán `new`. Finding động được so theo (weakness, test id), finding tĩnh theo (weakness, file tương đối), ưu tiên dòng gần nhất, để code bị dời chỗ không bị tính thành "fixed + new". Exit code là 3 nếu còn finding mở hoặc có finding mới.

## 8. Log và telemetry

```bash
./t3 telemetry inspect shop-staging     # mỗi nguồn: số file, số sự kiện, khoảng thời gian, kết quả, top principal/action/resource, lỗi parse
./t3 telemetry show shop-staging --limit 20 [--source cloudtrail_json] [--json]
```

Các định dạng được đưa về một schema chung (`ts, principal, action, service, resource_type, resource_id, result, error_code, source_ip, user_agent, region, host, raw_ref`):

- CloudTrail: file `{"Records": [...]}` một dòng hoặc nhiều dòng, `.json.gz`, hoặc JSONL;
- auditd: các bản ghi được gom theo số serial của sự kiện, giải mã hex, đổi số syscall x86_64 sang tên;
- k8s audit: chỉ giữ stage `ResponseComplete`;
- Vault audit: chỉ giữ bản ghi response, vì bản ghi này mang kết quả;
- JSONL tùy biến: theo `mapping`.

`./t3 lab export-cloudtrail` chuyển audit của KMS mock sang file CloudTrail để thử luồng này trong lab. Phần phân tích (rule, anomaly, ATT&CK) thuộc Phase 5 và chưa có.

## 9. Ví dụ đầy đủ với productsim

`lab/productsim` là một dịch vụ ghi chú nhỏ chạy HTTPS bằng CA của lab. Dịch vụ có đăng nhập trả JWT ES256 (kèm JWKS), cookie session, CSRF, reset mật khẩu, API key và ghi chú mã hóa AES-GCM dạng `enc:v1:…`. Bản `flawed` có 8 lỗi ghi trong `lab/productsim/ground_truth.yaml`. Hai profile `configs/targets/productsim-{secure,flawed}.yaml` có `environment: staging`.

```bash
bash lab/productsim/run.sh start secure && bash lab/productsim/run.sh start flawed     # cổng 8085, 8086
export PRODUCTSIM_USER=tester PRODUCTSIM_PASS=t3-lab-password                          # tài khoản mặc định của fixture
export PRODUCTSIM_FLAWED_EXPIRED="$(bash lab/productsim/run.sh mint-expired flawed)"
./t3 targets check productsim-flawed
./t3 scan -t productsim-flawed --plan
./t3 scan -t productsim-flawed --level full --allow-state-change
./t3 retest --run <run của flawed> --target productsim-secure
```

Kết quả ngày 2026-12-10:

| Lần chạy | Gate | Request tới service |
|---|---|---|
| productsim-flawed, passive | FAIL: static bắt 8 finding high/critical, DT-LOG-SECRETS thấy `token=` trong log | 0 |
| productsim-secure, passive | CONDITIONAL: SR-03 (nonce) không kiểm chứng được khi không gửi request | 0 |
| productsim-flawed, full + đổi trạng thái | FAIL, 9 finding high/critical và 4 medium | 1274 |
| productsim-secure, full + đổi trạng thái | PASS | 1276 |
| retest run flawed trên cùng bản flawed | 13 still_open | |
| retest run flawed trên bản secure | 13 fixed | |

Cả 8 lỗi của bản flawed đều bị bắt:

- session seed theo giờ: tái tạo được bằng `random.Random(unix_time)`;
- CSRF 64 bit suy từ session: quá ngắn, 59/60 giá trị trùng;
- reset token 32 bit;
- API key từ `random.getrandbits`: clone được MT19937 từ 156 key, đoán đúng 176 word tiếp theo;
- hash mật khẩu MD5: chỉ static bắt được;
- counter nonce trong RAM: hai lần khởi động cấp cùng 50 nonce, khôi phục được plaintext 5/5 lần;
- JWT không kiểm chữ ký: chấp nhận alg=none, token đã hết hạn và HS256 ký bằng public key;
- reset token ghi vào log.

## 10. Rủi ro khi chạy không ràng buộc và hook để xử lý

| Rủi ro | Hiện trạng | Hook |
|---|---|---|
| Token mẫu thật, khóa khôi phục được nằm nguyên văn trong evidence | DT-SAMPLE-* lưu mọi giá trị; DT-ECDSA-NONCE lưu khóa riêng khôi phục được | `Redactor` |
| Gọi host ngoài phạm vi | `engagement.scope_hosts` chỉ được ghi lại | `PolicyGuard` |
| Nội dung từ product (response, log) điều khiển agent ở Phase 6 | chuyển nguyên văn cho agent | `UntrustedContent` |
| Restart/rotation trên production | đã cần `--level full --allow-state-change` ở môi trường khác lab | `ReleaseApprover` hoặc guard theo `environment` |
| Dashboard chứa evidence thật nhưng không có đăng nhập | chỉ bind 127.0.0.1 | `dashboard_auth` |
| Gửi quá nhiều request | `rate_limit_rps`, `max_concurrency` có nhưng mặc định không giới hạn; `--plan` cho số ước tính | `budgets` trong `policy.yaml` |

## 11. Chạy trong CI

Mức passive không cần credential nên chạy được trên mỗi pull request. Mức active chạy định kỳ trên staging, credential lấy từ secret của CI. Ví dụ GitHub Actions:

```yaml
name: t3
on:
  pull_request:
  schedule: [{cron: "0 19 * * *"}]   # 02:00 giờ Việt Nam
jobs:
  t3:
    runs-on: ubuntu-latest
    permissions: {contents: read, security-events: write}
    steps:
      - uses: actions/checkout@v4
      - run: ./t3 scan -t shop-staging --level ${{ github.event_name == 'schedule' && 'active' || 'passive' }}
        env:
          SHOP_USER: ${{ secrets.T3_SHOP_USER }}
          SHOP_PASS: ${{ secrets.T3_SHOP_PASS }}
      - if: always()
        run: cp "$(ls -t reports/*.sarif | head -1)" t3.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: {sarif_file: t3.sarif, category: t3agent}
```

## 12. Giới hạn hiện tại

- Rule static chỉ có cho Python và C/C++. Java nằm trong Phase 7; ngôn ngữ khác viết thêm khi product cần.
- Chưa đối chiếu CVE từ SBOM (Phase 4) và chưa hunting trên log (Phase 5). Hiện SBOM chỉ được kiểm kê, log chỉ được chuẩn hóa.
- OpenAPI không mô tả cookie và blob mã hóa, nên sampler cho hai loại này phải thêm tay theo gợi ý của `targets init`/`targets check`.
- Black-box chỉ thấy giá trị product trả ra. Nonce/IV dùng nội bộ (không xuất hiện trong response) cần probe nhúng vào staging (Phase 3).
