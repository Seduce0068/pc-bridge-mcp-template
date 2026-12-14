# pc-bridge-mcp

Read-first な PC / Android 操作のための Streamable HTTP MCP サーバ
（Rust, std + serde_json + Unix 限定 signal-hook, `#![forbid(unsafe_code)]`）。

## 構成

| ファイル | 内容 |
| --- | --- |
| `src/main.rs` | 設定の読み込みと HTTP サーバ起動 |
| `src/security.rs` | `Config`（許可ルート・トークン・ADB/HA 設定）と入力検証 |
| `src/http.rs` | Streamable HTTP の受け口 |
| `src/mcp.rs` | MCP プロトコル（初期化・ツール一覧・呼び出し） |
| `src/tools.rs` | ツール定義と実装 |
| `src/dsh_jobs.rs` | 非同期 DSH ヘッドレスジョブ管理（開始・状態確認・キャンセル） |
| `src/proc.rs` | 外部コマンド実行（タイムアウト・出力上限つき） |

## 起動

```bash
cargo build --release
PC_BRIDGE_TOKEN_FILE=~/.config/pc-bridge/token \
PC_BRIDGE_ALLOWED_ROOTS="$HOME/workspace" \
./target/release/pc-bridge-mcp
```

主要な環境変数（テンプレートは `.env.example` を参照）:

- `PC_BRIDGE_BIND`（既定 `127.0.0.1:8088`）
- `PC_BRIDGE_TOKEN_FILE` または `PC_BRIDGE_TOKEN`（既定ファイル `~/.config/cloudflare/pc-bridge-token`）
- `PC_BRIDGE_ALLOWED_ROOTS`（**必須**・コロン区切りの許可ディレクトリ）
- `PC_BRIDGE_ALLOW_ACTIONS`（書き込み・実行系ツールを有効にする場合のみ `true` / `1`）
- `PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS`（既定 `false`。`pc.dsh_run_start` の `permission_mode: "danger-full-access"` を明示許可する場合のみ `true` / `1`）
- `PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS`（非同期 DSH ジョブの同時実行上限。既定 `10`、許容範囲 `1`〜`32`）
- `PC_BRIDGE_ADB_MODEL`（任意・優先する Android 端末モデル名。未指定時は最初に見つかった実機を選択）
- `PC_BRIDGE_HA_URL`・`PC_BRIDGE_HA_TOKEN_FILE`・`PC_BRIDGE_NTFY_TOPIC_FILE`
- `PC_BRIDGE_HUB_ROOT`（agent-hub のローカルパス。既定 `~/agent-hub`）

## ツール

読み取り専用:

| ツール | 内容 |
| --- | --- |
| `pc.system_status` | PC の状態 |
| `pc.list_dir` / `pc.read_file` | 許可ルート内の一覧・読み取り |
| `pc.git_status` / `pc.git_diff` | git 状態・差分 |
| `phone.status` / `phone.list_files` | Android の状態・ファイル一覧 |

通知・問い合わせ（常時）:

| ツール | 内容 |
| --- | --- |
| `hub.get_state` / `hub.memory_search` | Tier 1 agent-hub の状態・共有メモリ検索 |
| `pc.notify` / `phone.notify` | スマホ通知 |
| `pc.dsh_ask` | DSH への同期読み取り専用問い合わせ（90秒上限） |

`PC_BRIDGE_ALLOW_ACTIONS` を設定したときのみ有効:

| ツール | 内容 |
| --- | --- |
| `hub.log_event` / `hub.memory_upsert` | agent-hub への追記・メモリ更新（秘密/PII/絶対パス拒否） |
| `phone.open_url` | スマホで URL を開く（https のみ・1024 文字以内） |
| `pc.dsh_run_start` / `pc.dsh_run_status` / `pc.dsh_run_cancel` | DSH ヘッドレスの非同期実行・ポーリング・キャンセル（`read-only` / `workspace-write`、および `PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true` の場合のみ `danger-full-access`、同時実行上限は既定10件・環境変数で1〜32件、30〜1800秒） |

## 安全方針

- 許可ルート（`PC_BRIDGE_ALLOWED_ROOTS`）の外は読まない・書かない。パスは canonicalize 後に検証する。
- 既定は読み取り専用。書き込み・通知・実行系は `PC_BRIDGE_ALLOW_ACTIONS` を明示したときだけ公開。
- トークンは環境変数またはファイルから読み、ログ・応答に出さない。
- `hub.*` の書き込みは `PC_BRIDGE_ALLOW_ACTIONS` 必須で、秘密値・PII・`/home/` 等の絶対パスを拒否する。
  `hub.memory_search` / `hub.get_state` も Tier 2 相当のパス・行を返さない。
- `pc.dsh_run_*` は `PC_BRIDGE_ALLOW_ACTIONS` 必須で、`cwd` / `add_dirs` は許可ルート内に制限し、同時実行数（既定10、`PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS` で1〜32）・出力容量（ストリームあたり256KiB）・タイムアウト（最大1800秒）を強制する。`danger-full-access` は既定拒否（Fail-Closed）で、`PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true` / `1` の場合のみ許可する。
- Unix では `pc.dsh_run_*` のジョブを独立プロセスグループ（`pgid == pid`）で起動し、キャンセル・タイムアウト・シャットダウン時にグループ単位で `TERM` → `KILL` を送出する。ただし `setsid` 等で別セッション/別プロセスグループへ明示的に離脱した子孫プロセスは PGID シグナルによる封じ込め対象外であり、サービス停止時は systemd の cgroup 回収（`KillMode=control-group`）に依存する。

## 開発

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```
