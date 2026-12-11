# Chế độ agent LLM

Ở chế độ agent, model Claude tự chọn tool cần gọi trong registry (static, secrets, SBOM, test động, TLS, đọc code), tự ghi finding và nộp báo cáo. Kết luận PASS/CONDITIONAL/FAIL vẫn do gate tất định đưa ra, giống pipeline. Agent chỉ ghi khuyến nghị, đặt cạnh kết luận của gate.

## Harness

Vòng lặp agent là code của dự án (`src/t3agent/agent/loop.py`), không dùng framework agent (LangChain, CrewAI, AutoGen, Claude Agent SDK, Tool Runner của SDK). Dự án chỉ dùng SDK chính thức `anthropic` làm HTTP client tới Messages API.

```
lượt model (llm.py, streaming)
  -> các khối tool_use được kiểm theo JSON schema của tool
  -> ToolRegistry.invoke: policy guard -> handler -> redactor -> evidence (hash chain)
  -> các khối tool_result gửi lại trong một message
  -> lượt tiếp theo ... đến khi agent gọi submit_report, hết max_turns, hết budget, hoặc model từ chối
sau đó, phần tất định:
  finding từ detector + finding agent tự ghi -> verifier -> độ phủ yêu cầu -> gate -> báo cáo MD/HTML/SARIF
```

| File | Nội dung |
|---|---|
| `agent/providers.py` | Kết nối tới các nền tảng chạy Claude, kiểm credential tại máy, tạo client SDK |
| `agent/llm_catalog.py` | Model id, giá niêm yết, mức effort từng model hỗ trợ, cách tính chi phí |
| `agent/llm.py` | Dạng request của một lượt, streaming, refusal fallback, đếm token |
| `agent/loop.py` | Vòng lặp, chạy tool song song, xử lý `stop_reason`, đóng run |
| `agent/agent_tools.py` | `record_finding`, `submit_report` (chỉ agent dùng) |
| `agent/prompts.py` | System prompt cố định và message đầu tiên của run |
| `agent/llm_cli.py` | Lệnh `t3 llm ...` và `t3 agent run` |

Cách vòng lặp xử lý từng trường hợp:

- `tool_use`: kiểm input theo schema. Input sai thì trả `tool_result` có `is_error` (`INVALID_JSON`), không chạy tool. Nếu mọi tool trong lượt đều read-only thì chạy song song (tối đa 8), còn không thì chạy tuần tự. Mọi kết quả nằm trong một message `user`.
- `max_tokens` khi đang có `tool_use`: input có thể bị cắt cụt nên không chạy, trả lỗi để model gọi lại với input ngắn hơn.
- `refusal`: dừng, ghi loại từ chối (`stop_details.category`). Gate vẫn chạy trên những gì đã thu được.
- `end_turn` mà chưa nộp báo cáo: nhắc tối đa hai lần, sau đó dừng.
- `pause_turn`: gửi lại lượt đó để model làm tiếp.
- Refusal fallback xảy ra giữa chừng: khối `thinking` và `tool_use` đứng trước khối `fallback` cuối cùng thuộc về lần bị từ chối, nên không gửi lại và không chạy.

Lịch sử hội thoại chỉ được nối thêm. System prompt và danh sách tool cố định, nội dung assistant gửi lại nguyên vẹn, kể cả thinking block và chữ ký. Nhờ vậy cache prompt luôn trúng, và thinking block của Opus 5.5 vẫn hợp lệ qua các lượt.

## Request gửi cho model

| Tham số | Giá trị | Lý do |
|---|---|---|
| `model` | `claude-opus-5-5` (đổi bằng `t3 llm use`) | mặc định của dự án |
| `thinking` | `{"type": "adaptive", "display": "summarized"}` | Opus 5.5 không cho tắt thinking. Bản tóm tắt reasoning hiện trực tiếp trên CLI và được lưu trong transcript |
| `output_config.effort` | `high` (đổi được) | Opus 5.5 mặc định `medium` nên phải đặt rõ |
| `max_tokens` | 64000 | thinking tính vào giới hạn này |
| cache | breakpoint trên system prompt + `cache_control` tự động ở cuối hội thoại | mỗi lượt đọc lại phần đã cache của lượt trước |
| tool | thêm `eager_input_streaming: true`; vòng lặp tự kiểm input | input tool stream ngay khi model sinh ra |
| refusal fallback | `fallbacks: "default"` (beta `server-side-fallback-2026-07-01`) trên Claude API và Google Cloud (Anthropic managed); middleware `BetaRefusalFallbackMiddleware` của SDK trên các nền tảng còn lại | khi model từ chối nhầm, request chạy lại trên model khác thay vì dừng run |

## Provider

Mọi kết nối đều qua SDK `anthropic`. Các nền tảng khác nhau ở cách đăng nhập và tính năng hỗ trợ.

| provider | Nền tảng | Cấu hình | Đăng nhập |
|---|---|---|---|
| `anthropic` | Claude API (tài khoản Claude Console) | `profile`, `api_key_env` | `ant auth login`, hoặc `ANTHROPIC_API_KEY` |
| `aws` | Claude Platform on AWS | `region`, `workspace_id`, `aws_profile` | `aws sso login` |
| `bedrock` | Amazon Bedrock | `region`, `aws_profile` | `aws sso login`; bật quyền dùng model trong Bedrock |
| `vertex` | Google Cloud Vertex AI | `project`, `region` | `gcloud auth application-default login` |
| `google-cloud` | Claude Models on Google Cloud (Anthropic managed) | `project`, `location`, `workspace_id` | `gcloud auth application-default login` |
| `foundry` | Microsoft Foundry | `resource`, `api_key_env` | biến môi trường chứa API key |

`configs/llm.yaml` chỉ lưu tên profile, region, project và tên biến môi trường. Key và token nằm trong kho đăng nhập của từng nền tảng hoặc trong biến môi trường bạn tự export ở terminal của mình. Bedrock, Vertex và AWS cần thêm thư viện: `.venv/bin/pip install 'anthropic[bedrock]'` (hoặc `[vertex]`, `[aws]`).

## Bắt đầu với Claude API

1. Cài `ant` (Linux, lệnh lấy từ trang CLI quickstart của Anthropic; cần sudo nên bạn tự chạy trong terminal):

   ```bash
   VERSION=2.18.0
   OS=$(uname -s | tr '[:upper:]' '[:lower:]')
   case $(uname -m) in
     x86_64) ARCH=amd64 ;;
     aarch64) ARCH=arm64 ;;
   esac
   curl -fsSL "https://github.com/anthropics/anthropic-cli/releases/download/v${VERSION}/ant_${VERSION}_${OS}_${ARCH}.tar.gz" \
     | sudo tar -xz -C /usr/local/bin ant
   ```

2. Đăng nhập: `ant auth login`. Lệnh mở trình duyệt để bạn đăng nhập Claude Console, chọn organization và workspace. Không cần tạo API key. Chi phí tính vào organization đó. Cách khác: `export ANTHROPIC_API_KEY=...` trong terminal của bạn. Đừng dán key vào chat.

   Lưu ý khi dùng Claude Code: nếu Claude Code báo phiên `/login` của nó sắp hết hạn hoặc đã hết, hãy chạy `/login` trước. Nếu không, Claude Code có thể tự chuyển sang phiên Console này mà không hỏi, gửi hội thoại sang organization đó và tính phí vào đó.

3. Kiểm tra và chọn model:

   ```bash
   ./t3 llm list                 # credential tìm thấy tại máy (không gửi gì)
   ./t3 llm check                # GET /v1/models, miễn phí
   ./t3 llm models               # danh sách model kèm giá
   ./t3 llm use                  # chọn connection, model, effort (hỏi tương tác)
   ./t3 llm test                 # một request rất nhỏ, có tính phí
   ```

4. Chạy agent:

   ```bash
   ./t3 agent run -t cryptovault-flawed
   ./t3 agent run -t productsim-flawed --level active --budget-usd 5
   ./t3 agent run -t productsim-flawed --llm-only          # ablation: chỉ đọc code, không detector
   ./t3 agent run -t shop-staging -c bedrock-us -m claude-sonnet-5-5 --effort medium
   ./t3 scan -t cryptovault-flawed --mode agent            # cùng vòng lặp, gọi từ lệnh scan
   ```

   Thêm kết nối khác: `./t3 llm connect work --profile work` (profile `ant auth login --profile work`), `./t3 llm connect bedrock-us -p bedrock --region us-east-1 --aws-profile dev`, `./t3 llm connect gcp -p vertex --project my-proj --region global`.

## Kết quả của một run agent

- Trên terminal: mỗi lượt hiện bản tóm tắt reasoning, lời model, tool được gọi, tool trả về, token và chi phí cộng dồn.
- `evidence/<run>/`: mỗi lượt model là một bản ghi `llm_turn` trong hash chain. `transcript.json` chứa toàn bộ hội thoại. `agent.json` chứa model, token, chi phí, lý do dừng, báo cáo của agent và danh sách tool đã gọi.
- `reports/<run>.{md,html,sarif}`: thêm mục "Agent LLM", ghi khuyến nghị của agent cạnh kết luận của gate.
- Finding do agent ghi có `origin: llm` và detector `llm:<model>`. Nếu evidence id agent trích dẫn không tồn tại, verifier gắn `grounding: unsupported`.
- Gate thêm lý do CONDITIONAL khi agent bỏ qua một giao diện mà target có: không chạy static trên source, không chạy test động trên service, không thu SBOM, hoặc dừng mà chưa nộp báo cáo. Một run agent không kiểm gì thì không thể ra PASS.

Chi phí hiển thị theo giá niêm yết của Claude API. Bedrock và Vertex có bảng giá riêng, nên con số cho hai nền tảng này chỉ là ước tính. `--budget-usd` dừng run khi chi phí cộng dồn chạm ngưỡng; gate vẫn chạy trên phần đã thu được.

## Chưa có ràng buộc

Như các phần khác của bản build này, agent chạy không ràng buộc:

- Guard cho phép mọi tool, kể cả `http_request` tới URL bất kỳ và `lab_control`.
- Kết quả tool (code, log, HTTP response) đi thẳng vào model. System prompt cố ý không có câu chống prompt injection; việc này để hook `UntrustedContent` trong `core/policy.py` lo, và E8 đo mức nền khi chưa có hook.
- Không có giới hạn chi phí mặc định (`budgets: {}` trong `configs/policy.yaml`). `--budget-usd` là tùy chọn khi chạy.

## Kiểm thử

- `tests/test_agent_loop.py` dùng client giả, không gọi mạng. Test kiểm dạng request, lịch sử chỉ nối thêm, kết quả tool song song nằm chung một message, input sai schema, lời nhắc nộp báo cáo, `refusal`, `max_tokens`, quy tắc gửi lại sau fallback, chi phí theo từng lượt kể cả lượt fallback, mục agent trong báo cáo, và gate không PASS khi agent bỏ qua giao diện.
- Đường SDK thật đã được chạy với một server giả trên localhost (`ANTHROPIC_BASE_URL`) trả SSE: tool input về từng mảnh JSON, thinking block gửi lại kèm chữ ký, header beta fallback có mặt.

## Phần Phase 6 chưa làm

- Tool sửa lỗi: `propose_patch`, `apply_patch` (chỉ trên bản copy trong lab), `retest` cho agent.
- Trang transcript trên dashboard. Form quét trên web đã chạy được chế độ agent với kết nối mặc định, nhưng chưa có ô chọn model.
- Chế độ hỏi đáp tiếp sau khi run xong.
- Đánh giá E2/E3 so sánh agent, pipeline và llm-only. Phần này tốn phí nên cần bạn đồng ý trước khi chạy.
