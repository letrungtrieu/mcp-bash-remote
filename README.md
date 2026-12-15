# mcp-bash-remote

MCP (Model Context Protocol) server chạy qua **Streamable HTTP**, cung cấp tool `bash` để thực thi lệnh shell trong một thư mục workspace cục bộ. Hỗ trợ sẵn **OAuth 2.1 (PKCE + DCR + Persistent Linking)** tương thích chuẩn **Google Gemini Web (`gemini.google.com`)** và tích hợp **Tailscale Funnel** để tự động expose qua HTTPS công khai.

## Yêu cầu

- Node.js (khuyến nghị bản hỗ trợ ESM & `ES2022`)
- `pnpm` (`12.29.0`)
- `bash`
- `tailscale` CLI đã đăng nhập và bật Funnel (chỉ cần thiết khi bật `TAILSCALE_FUNNEL`)

## Cài đặt & Khởi chạy

```bash
pnpm install
cp .env.example .env
pnpm dev
```

Build và chạy bản production:

```bash
pnpm build
pnpm start
```

Khi khởi chạy ở chế độ mặc định (`AUTH_MODE=oauth`), server lắng nghe trên `127.0.0.1:<PORT>` và in ra:
- `Workspace`: đường dẫn tuyệt đối của workspace
- `Auth mode`: `oauth (Terminal OTP)` hoặc `oauth (OAUTH_PASSWORD)`
- `OAuth DB`: đường dẫn file lưu state OAuth (`.oauth-state.json`)
- `Local URL`: `http://127.0.0.1:<PORT>/mcp`
- `Public URL`: `https://<your-node>.ts.net[:<TAILSCALE_HTTPS_PORT>]/mcp` (khi bật Tailscale Funnel)

---

## Kết nối với Gemini Web (`gemini.google.com`)

1. Khởi chạy server với `AUTH_MODE=oauth` và `TAILSCALE_FUNNEL=1` (mặc định), đợi dòng `Public URL: https://<your-node>.ts.net/mcp`.
2. Trên trình duyệt, mở **[gemini.google.com](https://gemini.google.com)**:
   - Vào **Settings → Connected Apps** (hoặc **Personal Intelligence → Connected Apps**), mục **Custom apps → Add a custom app**.
   - Hoặc vào thẳng **Gemini Apps Developer Mode** tại **[gemini.google.com/devmode](https://gemini.google.com/devmode)** để xem trực tiếp *Event Log*, *Tool Schemas* và *Authentication*.
3. Dán `Public URL` (`https://<your-node>.ts.net/mcp`) và bấm **Next**:
   - Gemini sẽ tự discovery metadata (`/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server`), tự đăng ký client qua DCR (`POST /register`), rồi mở trang xác nhận (Consent) của server.
   - Nếu không đặt `OAUTH_PASSWORD`, xem mã xác nhận 1 lần (`XXXX-XXXX`) in trên terminal máy local, nhập vào trang Consent và bấm **Approve**.
   - Nếu đã đặt `OAUTH_PASSWORD`, nhập mật khẩu đó và bấm **Approve**.
4. Sau khi kết nối, gọi tool trong chat bằng `@<tên app>` (cũng dùng được trên Gemini mobile app). Kết nối được duy trì bền vững qua restart nhờ lưu state ở `.oauth-state.json` và cơ chế **Persistent Linking** (không xoay vòng `refresh_token` theo khuyến nghị của Google).

> **Lưu ý về Manual Client Registration:** Nếu muốn nhập tay `Client ID` và `Client Secret` ở mục *Advanced features → Show more* trên Gemini Web thay vì dùng DCR, cấu hình thêm `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, và `OAUTH_CLIENT_REDIRECT_URIS`.

---

## Cấu hình biến môi trường

### Bảng tổng quan

| Biến môi trường | Kiểu / Giá trị hợp lệ | Mặc định | Mô tả ngắn |
| :--- | :--- | :--- | :--- |
| `PORT` | Số nguyên (cổng TCP) | `8767` | Cổng HTTP cục bộ trên `127.0.0.1`. |
| `WORKSPACE_DIR` | Đường dẫn thư mục | `$HOME` (`os.homedir()`) | Thư mục gốc nơi thực thi các lệnh `bash`. |
| `CMD_TIMEOUT_MS` | Số nguyên (mili-giây) | `15000` | Thời gian chờ tối đa cho mỗi lệnh `bash`. |
| `LOG_OUTPUT` | `"1"` để bật | Tắt | In xem trước output của lệnh thành công ra console. |
| `TAILSCALE_FUNNEL` | `"0"` / `"false"` để tắt | Bật (`true`) | Tự động bật Tailscale Funnel khi khởi chạy server. |
| `TAILSCALE_HTTPS_PORT` | Số nguyên (`443`, `8443`, `10000`) | `443` | Cổng HTTPS công khai của Tailscale Funnel. |
| `AUTH_MODE` | `"oauth"` \| `"secret"` | `"oauth"` | Chế độ xác thực endpoint MCP. |
| `PUBLIC_ORIGIN` | URL origin (`https://...`) | Tự lấy từ Tailscale / local | Origin công khai dùng làm OAuth `issuer` và metadata URL. |
| `OAUTH_PASSWORD` | Chuỗi ký tự | Bỏ trống (Terminal OTP) | Mật khẩu cố định cho trang Consent `/authorize`. |
| `OAUTH_STATE_FILE` | Đường dẫn file JSON | `./.oauth-state.json` | File lưu DCR clients và tokens (quyền `0600`). |
| `OAUTH_ALLOWED_REDIRECT_ORIGINS` | Danh sách URL, cách nhau dấu phẩy | Rỗng | Origin/prefix `redirect_uri` cho phép thêm ngoài Google Gemini & loopback. |
| `OAUTH_ACCESS_TOKEN_TTL_SEC` | Số nguyên (giây) | `3600` | Thời hạn sống của OAuth `access_token` (mặc định 1 giờ; personal MCP nên tăng lên 7–30 ngày). |
| `OAUTH_ACCESS_TOKEN_GRACE_SEC` | Số nguyên không âm (giây) | `120` | Khoảng đệm chấp nhận `access_token` vừa hết hạn để tránh `401` do độ trễ sync cluster. |
| `OAUTH_REFRESH_TOKEN_TTL_SEC` | Số nguyên (giây) | `2592000` | Thời hạn sống của OAuth `refresh_token` (30 ngày, tự gia hạn khi refresh). |
| `OAUTH_CLIENT_ID` | Chuỗi ký tự | Bỏ trống | Client ID tĩnh (chế độ Manual Client Registration). |
| `OAUTH_CLIENT_SECRET` | Chuỗi ký tự | Bỏ trống | Client Secret tĩnh đi kèm `OAUTH_CLIENT_ID`. |
| `OAUTH_CLIENT_REDIRECT_URIS` | Danh sách URL, cách nhau dấu phẩy | Rỗng | Danh sách `redirect_uri` chính xác cho client tĩnh. |
| `MCP_SECRET` | Chuỗi ký tự | Hex ngẫu nhiên 48 ký tự | Secret trong đường dẫn `/mcp/<MCP_SECRET>` (chỉ dùng khi `AUTH_MODE=secret`). |

---

### Chi tiết từng biến

#### Nhóm cơ bản & Tailscale

##### `PORT`
- **Mặc định:** `8767`
- **Chi tiết:** Cổng Express server lắng nghe trên `127.0.0.1`. Khi bật Tailscale Funnel, lưu lượng HTTPS được chuyển tiếp về `http://127.0.0.1:<PORT>`.

##### `WORKSPACE_DIR`
- **Mặc định:** `$HOME` (`os.homedir()`)
- **Chi tiết:** Thư mục gốc của workspace nơi tool `bash` thực thi lệnh (hỗ trợ tiền tố `~` và chuẩn hóa qua `path.resolve()`). Tham số `subdir` luôn bị ràng buộc bên trong `WORKSPACE_DIR` (chặn path traversal `../`).

##### `CMD_TIMEOUT_MS`
- **Mặc định:** `15000` (15 giây)
- **Chi tiết:** Giới hạn thời gian chạy (ms) cho mỗi lệnh `bash`. Tăng giá trị này nếu bạn thường chạy lệnh build/test dài.

##### `LOG_OUTPUT`
- **Mặc định:** Tắt (chỉ bật khi đặt `"1"`)
- **Chi tiết:** Khi đặt `LOG_OUTPUT=1`, server in thêm tối đa 500 ký tự đầu tiên của output đối với lệnh chạy thành công ra console.

##### `TAILSCALE_FUNNEL`
- **Mặc định:** Bật (`true`). Chỉ tắt khi đặt `"0"` hoặc `"false"`.
- **Chi tiết:** Tự động chạy `tailscale funnel --yes --https=<TAILSCALE_HTTPS_PORT> http://127.0.0.1:<PORT>` và tự đóng khi server nhận `SIGINT`/`SIGTERM`.

##### `TAILSCALE_HTTPS_PORT`
- **Mặc định:** `443`
- **Chi tiết:** Cổng HTTPS công khai cho Tailscale Funnel (thường hỗ trợ `443`, `8443`, `10000`).

---

#### Nhóm xác thực & OAuth 2.1

##### `AUTH_MODE`
- **Mặc định:** `oauth`
- **Giá trị hợp lệ:**
  - `oauth`: Bảo vệ endpoint `POST /mcp` bằng OAuth 2.1 Bearer Token, tự mở các endpoint chuẩn `/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server`, `/register`, `/authorize`, `/token`, `/revoke`, `/oauth/consent`.
  - `secret`: Chế độ cũ không dùng OAuth, endpoint nằm tại `POST /mcp/<MCP_SECRET>`.

##### `PUBLIC_ORIGIN`
- **Mặc định:** Tự động xác định:
  - Khi `TAILSCALE_FUNNEL` bật: tự lấy `publicOrigin` (`https://<node>.ts.net[:port]`) ngay khi Tailscale Funnel sẵn sàng.
  - Khi `TAILSCALE_FUNNEL=0`: dùng `http://127.0.0.1:<PORT>` để test cục bộ (ví dụ với MCP Inspector).
- **Chi tiết:** Chỉ cần đặt khi bạn tự expose server qua reverse proxy / domain riêng (Cloudflare Tunnel, Nginx, Caddy, Cloud Run...) hoặc muốn cố định trước origin. Phải là URL `https://...` (trừ `localhost` / `127.0.0.1`).

##### `OAUTH_PASSWORD`
- **Mặc định:** Không đặt (kích hoạt chế độ **Terminal OTP**)
- **Chi tiết:** Kiểm soát cách bạn phê duyệt trên trang Consent khi một MCP client chuyển hướng trình duyệt tới `/authorize`:
  - **Không đặt (khuyên dùng khi chạy trực tiếp):** Server tạo mã OTP 1 lần dạng `XXXX-XXXX` (hiệu lực 5 phút, tối đa 5 lần nhập sai) và in nổi bật ra terminal local. Kẻ ngoài internet không thể đọc terminal để tự phê duyệt.
  - **Có đặt:** Trang Consent yêu cầu nhập đúng mật khẩu này (so sánh constant-time bằng `crypto.timingSafeEqual`). Tiện khi chạy server nền (`systemd`/`pm2`) không tiện mở terminal xem OTP.

##### `OAUTH_STATE_FILE`
- **Mặc định:** `./.oauth-state.json` (tính theo `process.cwd()`)
- **Chi tiết:** Lưu danh sách client đăng ký qua DCR, access tokens và refresh tokens ra đĩa (ghi atomic, quyền `0600`, đã thêm vào `.gitignore`) để restart server không làm đứt kết nối trên Gemini Web. Xóa file này để thu hồi toàn bộ client và token ngay lập tức.

##### `OAUTH_ALLOWED_REDIRECT_ORIGINS`
- **Mặc định:** Rỗng
- **Chi tiết:** Server áp dụng allowlist chặt cho `redirect_uri` ở cả `/register` (DCR) lẫn `/authorize`. Mặc định luôn cho phép:
  - Các Redirect URI chính thức của Google Gemini:
    - `https://oauth-redirect.googleusercontent.com/r/*` và `/a/*`
    - `https://oauth-redirect-sandbox.googleusercontent.com/r/*` và `/a/*`
    - `https://oauth-redirect-test.googleusercontent.com/r/*` và `/a/*`
    - `https://vertexaisearch.cloud.google.com/oauth-redirect`
  - Loopback local (`http://localhost:*`, `http://127.0.0.1:*`, `http://[::1]:*`) cho MCP Inspector / Gemini CLI.
- Nếu muốn kết nối thêm MCP client web khác, liệt kê origin hoặc URL prefix ngăn cách bởi dấu phẩy, ví dụ:
  ```dotenv
  OAUTH_ALLOWED_REDIRECT_ORIGINS=https://claude.ai,https://chatgpt.com
  ```

##### `OAUTH_ACCESS_TOKEN_TTL_SEC`, `OAUTH_ACCESS_TOKEN_GRACE_SEC` & `OAUTH_REFRESH_TOKEN_TTL_SEC`
- **Mặc định:** `3600` (1 giờ), `120` (2 phút grace), và `2592000` (30 ngày).
- **Chi tiết:** Thời hạn của access token và refresh token. Với personal MCP chạy trên máy cá nhân qua Tailscale Funnel, nên tăng `OAUTH_ACCESS_TOKEN_TTL_SEC` (ví dụ `2592000` = 30 ngày) để tránh lỗi refresh khi máy sleep/tắt. Khi Gemini làm mới token qua `grant_type=refresh_token`, server giữ nguyên `refresh_token` cũ và gia hạn thêm `OAUTH_REFRESH_TOKEN_TTL_SEC` giây (đúng khuyến nghị **Persistent Linking** của Google). `OAUTH_ACCESS_TOKEN_GRACE_SEC` giúp tránh `401` giả khi các node Google còn giữ token cũ vừa quá hạn vài giây.

##### `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `OAUTH_CLIENT_REDIRECT_URIS`
- **Mặc định:** Không đặt (dùng DCR tự động)
- **Chi tiết:** Khai báo 1 OAuth client tĩnh cho trường hợp nhập tay credentials trong mục *Advanced features → Show more* trên Gemini Web. Khi đặt `OAUTH_CLIENT_ID`, cần khai báo thêm `OAUTH_CLIENT_REDIRECT_URIS` (các redirect URI chính xác, ngăn cách bằng dấu phẩy).

##### `MCP_SECRET`
- **Mặc định:** Tự sinh ngẫu nhiên 48 ký tự hex mỗi lần khởi động
- **Chi tiết:** Chỉ dùng khi `AUTH_MODE=secret`. Tạo nhanh bằng `openssl rand -hex 24`.

---

## Cách nạp file `.env`

> **Lưu ý:** Ứng dụng đọc trực tiếp từ `process.env` (không tích hợp `dotenv`). Cần nạp `.env` trước khi chạy.

### Tạo nhanh file `.env` từ mẫu

```bash
cp .env.example .env
```

### Các cách chạy với `.env`

1. **Dùng `direnv` (khuyến nghị):** Dự án đã có sẵn file `.envrc` tự động export toàn bộ biến trong `.env`:
   ```bash
   direnv allow
   pnpm dev
   ```
2. **Nạp thủ công trong bash/zsh:**
   ```bash
   set -a && source .env && set +a
   pnpm dev
   ```
3. **Truyền trực tiếp trên dòng lệnh:**
   ```bash
   WORKSPACE_DIR=/path/to/project TAILSCALE_FUNNEL=0 pnpm dev
   ```

---

## Thông tin MCP Endpoint, OAuth Endpoints & Tool

- **MCP Endpoint:**
  - `AUTH_MODE=oauth`: `POST /mcp` (yêu cầu header `Authorization: Bearer <access_token>`)
  - `AUTH_MODE=secret`: `POST /mcp/<MCP_SECRET>`
  - `GET` và `DELETE` trả `405 Method Not Allowed` (hợp lệ cho stateless Streamable HTTP theo chuẩn Google Connected Apps).
- **OAuth 2.1 Endpoints (khi `AUTH_MODE=oauth`):**
  - `GET /.well-known/oauth-protected-resource/mcp` (RFC 9728; kèm fallback tại `/.well-known/oauth-protected-resource`)
  - `GET /.well-known/oauth-authorization-server` (RFC 8414)
  - `POST /register` (Dynamic Client Registration - RFC 7591, `client_secret` không tự hết hạn)
  - `GET /authorize` & `POST /oauth/consent` (Authorization Code + PKCE `S256` + trang xác nhận CSRF/OTP/Password)
  - `POST /token` (`authorization_code` & `refresh_token`, hỗ trợ cả `client_secret_post` và `client_secret_basic`)
  - `POST /revoke` (RFC 7009 — vô hiệu hóa access/refresh token khi ngắt kết nối trên Gemini)
- **Tool cung cấp:** `bash`
  - `command` (`string`, bắt buộc): Lệnh bash cần thực thi (`bash -c <command>`).
  - `subdir` (`string`, tùy chọn): Thư mục con tương đối bên trong `WORKSPACE_DIR`.
  - **Annotations:** `readOnlyHint: false`, `destructiveHint: true`, `openWorldHint: true` (giúp Gemini Web hiển thị thẻ xác nhận trước khi thực thi).
- **Giới hạn mặc định trong mã nguồn:**
  - Request JSON tối đa: `1mb`
  - `maxBuffer` của tiến trình con: `4 MB`
  - Output trả về MCP client bị cắt gọn ở tối đa `30,000` ký tự (`MAX_OUTPUT_CHARS`).

## Lưu ý bảo mật

- Tool `bash` thực thi trực tiếp `bash -c` dưới quyền của user đang chạy server. Mặc dù `subdir` bị giới hạn trong `WORKSPACE_DIR`, bản thân lệnh bash vẫn có quyền truy cập hệ thống tương đương user hiện tại.
- Không chia sẻ `OAUTH_PASSWORD`, file `.oauth-state.json`, hay URL chứa `MCP_SECRET`.
- Khi không còn dùng trên Gemini Web, hãy bấm **Disconnect / Remove app** (Gemini sẽ gọi `/revoke`) hoặc xóa file `.oauth-state.json` rồi restart server để hủy toàn bộ phiên đã cấp.
