# pc-bridge-mcp

Read-first な PC / Android 操作のための Streamable HTTP MCP サーバ
（Rust, std + serde_json + Unix 限定 signal-hook, `#![forbid(unsafe_code)]`）。

## 対応プラットフォーム

本リポジトリの本運用対象は Linux / systemd 環境（Unix 限定 `signal-hook` / mode `0o600`・`0o700` / プロセスグループ管理 / `systemd --user` タイマー前提）です。
Windows 向けには `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` ガードによりビルド・非 Unix テストの移植性を確保していますが、ACL 保護・プロセスグループ終了・systemd 連携などの本運用機能は未実装です。

## 構成

| ファイル | 内容 |
| --- | --- |
| `src/main.rs` | 設定の読み込みと HTTP サーバ起動 |
| `src/security.rs` | `Config`（許可ルート・トークン・ADB/HA 設定）と入力検証 |
| `src/http.rs` | Streamable HTTP の受け口 |
| `src/mcp.rs` | MCP プロトコル（初期化・ツール一覧・呼び出し） |
| `src/tools.rs` | ツール定義と実装 |
| `src/claims.rs` | ワークスペース書き込みリース管理（`hub.claim_*`） |
| `src/hub.rs` | Tier 1 `agent-hub` 状態・メモリ・イベントログ |
| `src/jobs_ui.rs` | 非同期ジョブ監視 Web UI / PWA アセット |
| `src/dsh_jobs.rs` | 非同期 DSH ヘッドレスジョブ管理（開始・状態確認・キャンセル） |
| `src/proc.rs` | 外部コマンド実行（タイムアウト・出力上限つき） |
| `src/bin/dsh-task-queue/main.rs`（+ `state.rs`） | 読み取り専用 `gwscli tasks list_tasks` → ローカル `pc.dsh_run_start` ポーラー |

## 起動

```bash
cargo build --release
PC_BRIDGE_TOKEN_FILE=~/.config/pc-bridge/token \
PC_BRIDGE_ALLOWED_ROOTS="$HOME/workspace" \
./target/release/pc-bridge-mcp
```

主要な環境変数（テンプレートは `.env.example` を参照）:

- `PC_BRIDGE_BIND`（既定 `127.0.0.1:8088`。平文 HTTP のため既定ではループバックアドレスのみ許可）
- `PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND`（既定 `false`。TLS 終端プロキシと接続元制限の背後で非ループバック bind を明示許可する場合のみ `true` / `1`。有効時は起動時に `WARN:` を出力）
- `PC_BRIDGE_TOKEN_FILE` または `PC_BRIDGE_TOKEN`（既定ファイル `~/.config/cloudflare/pc-bridge-token`）
- `PC_BRIDGE_JOBS_TOKEN_FILE` または `PC_BRIDGE_JOBS_TOKEN`（任意・`/jobs*` 監視 UI / API / PWA アセット専用の読み取りトークン、`X-Jobs-Token` ヘッダで認証。8 バイト以上（ASCII 8 文字以上）かつ `PC_BRIDGE_TOKEN` と異なる値を起動時に強制し、未設定時は Fail-Closed で無効。`/mcp` には一切使用不可。Caddy `forward_auth` 等のリバースプロキシでは `/jobs*` ルートのみに `header_up X-Jobs-Token` を注入し、フル権限の `PC_BRIDGE_TOKEN` をプロキシやブラウザへ露出しない構成を推奨）
- `PC_BRIDGE_ALLOWED_ROOTS`（**必須**・コロン区切りの許可ディレクトリ）
- `PC_BRIDGE_ALLOW_WIDE_READ`（既定 `false`。`true` / `1` で `pc.list_dir` / `pc.read_file` / `pc.git_status` / `pc.git_diff` / `pc.run_readonly_cmd` に対し、機微パス以外の `PC_BRIDGE_ALLOWED_ROOTS` 外読み取りを許可する。`pc.dsh_ask` / `pc.dsh_run_start` の `cwd` / `add_dirs` には適用せず常に許可ルート内へ制限する）
- `PC_BRIDGE_ALLOW_ACTIONS`（書き込み・実行系ツールを有効にする場合のみ `true` / `1`）
- `PC_BRIDGE_ATOMIC_INSTALL_ALLOWLIST`（任意・カンマまたはコロン区切り。`pc.atomic_install_binary` で `~/.local/bin/<name>` への配置を許可するバイナリ名を追加する。先頭に `=` を付けると既定リストを置換する。不正エントリは `WARN:` を出して無視し、有効リストは起動バナーへ出力する）
- `PC_BRIDGE_SYNC_UNIT_ALLOWLIST`（任意・カンマまたはコロン区切り。`pc.trigger_sync_unit` で起動を許可する systemd `--user` `.service` ユニット名。未設定時は既定 `all-repos-notebook.service`。明示空値や全エントリ不正時は空リストとなり fail-closed で拒否し、不正エントリは `WARN:` を出して無視する）
- `PC_BRIDGE_READONLY_CURL_ALLOWLIST`（任意・カンマ区切りの `<port>:<path_prefix>` 形式。`pc.run_readonly_cmd` の `curl http://127.0.0.1` で許可するループバックポートとパスプレフィックス。未設定時は既定 `8088:/healthz,8088:/readyz,14490:/__health,14491:/__health,14181:/ping,14183:/ping`。明示空値や全エントリ不正時は空リストとなり fail-closed で拒否し、不正エントリは `WARN:` を出して無視する）
- `PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS`（既定 `false`。`pc.dsh_run_start` の `permission_mode: "danger-full-access"` を明示許可する場合のみ `true` / `1`）
- `PC_BRIDGE_ALLOW_AGY_AUTO`（既定 `false`。`pc.agy_run_start` / `pc.agy_run_status` / `pc.agy_run_cancel` の公開（`PC_BRIDGE_ALLOW_ACTIONS=true` も必要）と `pc.quota_status` の `agy usage` 取得を有効化する場合のみ `true` / `1`）
- `PC_BRIDGE_ALLOW_DSBOT_AUTO`（既定 `false`。`pc.dsbot_run_start` / `pc.dsbot_run_status` / `pc.dsbot_run_cancel` の公開（`PC_BRIDGE_ALLOW_ACTIONS=true` も必要）を有効化する場合のみ `true` / `1`）
- `PC_BRIDGE_DSBOT_API_PORT`（任意・DS Bot Local API のループバックポート。既定 `17830`、`1`〜`65535`）
- `PC_BRIDGE_DSBOT_API_TOKEN`（DS Bot Local API 用の Bearer トークン。8 文字以上を必須とし短い場合は起動時・呼び出し時に Fail-Closed。起動バナーは設定有無のみ出力）
- `PC_BRIDGE_DSBOT_BOT_ALLOWLIST`（任意・カンマまたはコロン区切りの bot 宛先許可リスト。既定 `local-builder,hub-librarian`。`vault-keeper` / `vault_keeper` は設定しても常に拒否）
- `PC_BRIDGE_DSBOT_GROUP_ALLOWLIST`（任意・カンマまたはコロン区切りの group 宛先許可リスト。既定 `dev-office`。`vault-keeper` / `vault_keeper` は設定しても常に拒否）
- `PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS`（非同期 DSH ジョブの同時実行上限。既定 `10`、許容範囲 `1`〜`32`、`0` または `unlimited` で無制限）
- `PC_BRIDGE_MAX_DSH_TIMEOUT_SECS`（非同期 DSH / agy ジョブのタイムアウト上限秒数。既定 `0`（無制限・上限なし）。`30` 以上の整数を指定すると正値の上限および `timeout_secs` 省略時の既定値になる。`timeout_secs: 0` は常に無制限）
- `PC_BRIDGE_DSH_SCOPE_ENABLED`（既定 `true`。Unix で `systemd-run` が利用可能な場合、非同期 DSH ジョブを `systemd-run --user --scope`（`OOMPolicy=kill`、既定 `MemoryHigh=12G` / `MemoryMax=16G` / `MemorySwapMax=2G`、ユニット名 `pc-bridge-dsh-<job_id>`）で起動する Phase 1 メモリ隔離。`false` / `0` または `systemd-run` 不在時は従来の直接起動へフォールバック）
- `PC_BRIDGE_DSH_SCOPE_MEMORY_HIGH`・`PC_BRIDGE_DSH_SCOPE_MEMORY_MAX`・`PC_BRIDGE_DSH_SCOPE_MEMORY_SWAP_MAX`（任意・上記 scope のメモリ値。未設定/空は既定値）・`PC_BRIDGE_DSH_SCOPE_SYSTEMD_RUN`（任意・`systemd-run` のパス。既定 `/usr/bin/systemd-run`）
- `PC_BRIDGE_MAX_CONCURRENT_AGY_JOBS`（非同期 agy ジョブの同時実行上限。既定 `10`、許容範囲 `1`〜`32`）
- `PC_BRIDGE_NOTIFY_ON_JOB_FINISH`（既定 `true`。非同期 DSH ジョブ終了時のスマホ通知を無効化する場合は `false` / `0`）
- `PC_BRIDGE_DSH_DONE_EMAIL_ENABLED`（既定 `false`。非同期 DSH / agy ジョブ完了時の `[DSH-DONE]` メール通知（`gwscli gmail send_message`）を有効化する場合のみ `true` / `1`。`pc.dsh_run_start` / `pc.agy_run_start` に任意パラメータ `notify_route`（単一タグ）または `notify_route_lanes`（1〜4 件の配列、`notify_route` と排他）を渡すと件名末尾へ `[ROUTE:<TAG>]` を付与（`notify_route_lanes` 指定時は送信ワーカーがスレッド専用の候補レーン群から LRF で自動選択してクールダウン遅延を回避）。`notify_route` 未指定（既定ルート）時は、メール送信ワーカーが LRF（Least-Recently-Fired）で無印 `[DSH-DONE]` と追加レーン（既定 `DSH-L2`, `DSH-L3`）を自動選択してクールダウン遅延を回避する。モデル障害分類時のみ件名末尾へ `[MODEL:<TAG>]` を追加し、本文末尾へ `model:` / `failure_category:` / `failure_detail:` の 3 行を追記する（通常時は従来の 6 行）。補助 CLI `pc-done-notify` は `pc-done` / `ci-watch` / `merge-watch` と `--route <TAG>` をサポート。`PC_BRIDGE_DSH_DONE_EMAIL_TO` 未設定または不正メール形式では無効）・`PC_BRIDGE_DSH_DONE_EMAIL_TO`・`PC_BRIDGE_DSH_DONE_GWSCLI_PATH`（未設定時は `$HOME/.local/bin/gwscli`、未存在なら `gwscli`）・`PC_BRIDGE_DSH_DONE_EMAIL_TIMEOUT_SECS`（既定 `15`、`1`〜`60` にクランプ。capacity 16 の直列キュー、ジョブ単位の重複送信防止、3 連続失敗で 600 秒 Open のサーキットブレーカー付き）・`PC_BRIDGE_DSH_DONE_LRF_LANES`（任意・既定ルート向け LRF 追加レーンのカンマ区切りリスト。既定 `"DSH-L2,DSH-L3"`。空文字 / `off` / `none`（大文字小文字不問）で追加レーン無効・無印のみ。各要素は `validate_notify_route` で検証し重複除去・不正値は警告スキップ）・`PC_BRIDGE_DSH_DONE_LRF_COOLDOWN_SECS`（任意・LRF レーンのクールダウン秒数。既定 `930`、`60`〜`3600` にクランプ）
- `PC_BRIDGE_REQUIRE_NOTIFY_ROUTE`（任意・`pc.dsh_run_start` / `pc.agy_run_start` のルート指定ガード。`off` / `warn` / `enforce`、既定 `warn`。不正値・非 UTF-8 値は起動時に Fail-Closed エラーとなり、設定変更の反映にはサービス再起動が必要。`PC_BRIDGE_DSH_DONE_EMAIL_ENABLED=false` 時も呼び出し元の事前抑止ガードとして動作する。`notify_route` / `notify_route_lanes` / `allow_default_route: true` がすべて未指定の呼び出しに対し、`warn` ではジョブ起動成功時に `stderr` 警告と応答 JSON への `notify_route_warning` / `next_required_steps` 付与を行い、`enforce` では構造化 `stderr` ログと 2 レーン `email_based` トリガー登録ヒント付きで拒否する。`off` 時も明示指定された `notify_route` / `notify_route_lanes` には `<TAG>` 展開済みの `next_required_steps`、および `allow_default_route: true` が応答に含まれる。`allow_default_route: true` は認可境界ではなくオーケストレーター／cron 向けの運用ガードであり、`enforce` 切替前に最新の `dsh-task-queue` バイナリへ更新すること）
- `PC_BRIDGE_ADB_MODEL`（任意・優先する Android 端末モデル名。未指定時は最初に見つかった実機を選択）
- `PC_BRIDGE_HA_URL`・`PC_BRIDGE_HA_TOKEN_FILE`・`PC_BRIDGE_NTFY_TOPIC_FILE`
- `PC_BRIDGE_HUB_ROOT`（agent-hub のローカルパス。既定 `~/agent-hub`）

### Jobs UI のアクセス

`/jobs/`（監視 UI / API / PWA asset）は `X-Jobs-Token`（推奨）または `X-Bridge-Token` による認証が必要です。通常のブラウザ直接アクセスではこれらのヘッダを付与できないため、Caddy `forward_auth` 等のリバースプロキシで `/jobs*` にのみ `X-Jobs-Token` を注入して利用してください。`PC_BRIDGE_TOKEN`（フル権限）をブラウザや共有プロキシへ露出しない構成を推奨します。

## ツール

読み取り専用:

| ツール | 内容 |
| --- | --- |
| `pc.system_status` | PC の状態 |
| `pc.list_dir` / `pc.read_file` | 許可ルート内（`PC_BRIDGE_ALLOW_WIDE_READ=true` 時は機微パス以外の任意パス）の一覧・読み取り |
| `pc.git_status` / `pc.git_diff` | git 状態・差分（`PC_BRIDGE_ALLOW_WIDE_READ=true` 時は機微パス以外の任意リポジトリ可） |
| `pc.run_readonly_cmd` | シェルなしの許可リスト診断コマンド（`systemctl --user` / `journalctl --user` / `readlink` / `ls` / `stat` / `sha256sum` / `ss` / `ps` / `df` / `free` / `curl http://127.0.0.1`（`PC_BRIDGE_READONLY_CURL_ALLOWLIST` 許可ポート・パスのみ）に限定。`/usr/bin`・`/bin` 絶対パス＋固定 `PATH=/usr/bin:/bin`、正のフラグ許可リスト、32KB/ストリーム上限） |
| `pc.dsh_models` | DSH モデルカタログとクールダウン／`blocked` 健全性状態（`health_file` パスを含む） |
| `pc.quota_status` | `agy usage`（120秒 TTL キャッシュ・15秒スロットル・single-flight・stderr 破棄）と `pc.dsh_models` 健全性状態を統合返却する読み取り専用ツール（`agy` 取得は `PC_BRIDGE_ALLOW_AGY_AUTO` でゲート） |
| `phone.status` / `phone.list_files` | Android の状態・ファイル一覧 |

通知・問い合わせ（常時）:

| ツール | 内容 |
| --- | --- |
| `hub.get_state` / `hub.memory_search` | Tier 1 agent-hub の状態・共有メモリ検索 |
| `hub.claim_list` | クロスハーネスのタスク/PR/レビュー lease と完了済み冪等レコードの一覧（読み取り専用） |
| `pc.notify` / `phone.notify` | スマホ通知 |
| `pc.dsh_ask` | DSH への同期読み取り専用問い合わせ（90秒上限） |

`PC_BRIDGE_ALLOW_ACTIONS` を設定したときのみ有効:

| ツール | 内容 |
| --- | --- |
| `hub.log_event` / `hub.memory_upsert` | agent-hub への追記・メモリ更新（秘密/PII/絶対パス拒否） |
| `hub.claim_acquire` / `hub.claim_renew` / `hub.claim_release` | タスク/PR/レビューの lease 取得・TTL 更新・解放（ハーネス間の重複作業防止） |
| `phone.open_url` | スマホで URL を開く（https のみ・1024 文字以内） |
| `pc.atomic_install_binary` | `PC_BRIDGE_ALLOWED_ROOTS` 内の通常ファイルを `~/.local/bin/<name>` へ原子的に配置（src/dest とも `O_NOFOLLOW\|O_NONBLOCK`＋`fstat` 検証、128MiB 上限、インプロセス SHA-256 検証、`~/.local/share/pc-bridge-mcp/backups/<name>.prev-<nanos>-<seq>` へ退避＋`fsync`、`rename(2)`＋ディレクトリ `fsync`） |
| `pc.trigger_sync_unit` | `PC_BRIDGE_SYNC_UNIT_ALLOWLIST`（既定 `all-repos-notebook.service`、明示空値・不正値は fail-closed）に一致する systemd `--user` `.service` ユニットを `/usr/bin/systemctl --user start --no-block` で起動（シェルなし・プロセス内 Mutex＋ユニット別 45 秒クールダウン・`activating`/`active`/`reloading` 時は `already_active` でスキップ・`audit.jsonl`＋journald INFO 記録） |
| `pc.dsh_run_start` / `pc.dsh_run_status` / `pc.dsh_run_cancel` | DSH ヘッドレスの非同期実行・ポーリング・キャンセル（`read-only` / `workspace-write`、および `PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true` の場合のみ `danger-full-access`、同時実行上限は既定10件・`PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS` で1〜32件または`0`/`unlimited`、`timeout_secs` は既定 `0`＝無制限・正値は30秒以上（1〜29秒は30秒へクランプ、`PC_BRIDGE_MAX_DSH_TIMEOUT_SECS` に正値設定時のみ上限適用）・負数は拒否。無制限・4時間超ジョブは auto-lease を1時間ごとに自動更新） |
| `pc.agy_run_start` / `pc.agy_run_status` / `pc.agy_run_cancel` | 単発 agy の非同期実行・ポーリング・キャンセル（プロンプトは argv ではなく stdin 経由。`PC_BRIDGE_ALLOW_ACTIONS` と `PC_BRIDGE_ALLOW_AGY_AUTO` の両方が `true` の場合のみ公開。同時実行上限は既定10件（`PC_BRIDGE_MAX_CONCURRENT_AGY_JOBS` で1〜32件）、モデルは `gemini-4-neon-{low,medium,high,xhigh}` / `gemini-4-carbon-{low,medium,high,xhigh}` / `claude-opus-5-5-high` / `claude-sonnet-5-5-*` のみ許可、`timeout_secs` は既定 `0`＝無制限・正値は30秒以上（`PC_BRIDGE_MAX_DSH_TIMEOUT_SECS` に正値設定時のみ上限適用）） |

`PC_BRIDGE_ALLOW_ACTIONS` と `PC_BRIDGE_ALLOW_DSBOT_AUTO` を両方設定したときのみ有効:

| ツール | 内容 |
| --- | --- |
| `pc.dsbot_run_start` / `pc.dsbot_run_status` / `pc.dsbot_run_cancel` | DS Bot Local API（`127.0.0.1:<port>` 固定・既定 `17830`）への bot/group メッセージ送信、run 状態取得、run キャンセル（Bearer トークン必須、宛先は `PC_BRIDGE_DSBOT_BOT_ALLOWLIST` / `PC_BRIDGE_DSBOT_GROUP_ALLOWLIST` で許可、`vault-keeper` は常時拒否、応答・エラーは redaction、`notify_route` による完了通知ルート付与に対応） |

## 安全方針

- 許可ルート（`PC_BRIDGE_ALLOWED_ROOTS`）の外は読まない・書かない。パスは canonicalize 後に検証する。
- 既定はループバック待受のみ（`127.0.0.1` / `[::1]` / `localhost`）。サーバ自体は TLS 終端を持たないため、非ループバック bind は Fail-Closed で拒否し、`PC_BRIDGE_ALLOW_NON_LOOPBACK_BIND=true` / `1` の明示指定時のみ起動警告付きで許可する。
- 既定は読み取り専用。書き込み・通知・実行系は `PC_BRIDGE_ALLOW_ACTIONS` を明示したときだけ公開。
- **移行注記（v0.2.0）**: `pc.opencode_run_start` / `pc.opencode_run_status` / `pc.opencode_run_cancel` および `PC_BRIDGE_ALLOW_OPENCODE_AUTO` は削除しました。リモートからの非同期エージェント実行は `pc.dsh_run_start` / `pc.dsh_run_status` / `pc.dsh_run_cancel` を使用してください。
- トークンは環境変数またはファイルから読み、ログ・応答に出さない。
- `hub.*` の書き込みは `PC_BRIDGE_ALLOW_ACTIONS` 必須で、秘密値・PII・`/home/` 等の絶対パスを拒否する。
  `hub.memory_search` / `hub.get_state` も Tier 2 相当のパス・行を返さない。
- `pc.dsh_run_*`（`start` / `status` / `cancel`）は一体で `PC_BRIDGE_ALLOW_ACTIONS` 必須（`false` 時はいずれも Fail-Closed で拒否）とし、`cwd` / `add_dirs` は許可ルート内に制限する（`cwd` 省略時の既定 `/tmp` も `PC_BRIDGE_ALLOWED_ROOTS` 内に含まれる場合のみ許可）。同時実行数（既定10、`PC_BRIDGE_MAX_CONCURRENT_DSH_JOBS` で1〜32または`0`/`unlimited`）・出力容量（ストリームあたり256KiB）・タイムアウト（既定 `0`＝無制限。`PC_BRIDGE_MAX_DSH_TIMEOUT_SECS` に `30` 以上を指定した場合のみ省略時既定・正値上限が適用され、`timeout_secs: 0` は常に無制限・負数は拒否）を強制し、`danger-full-access` は既定拒否（Fail-Closed）で `PC_BRIDGE_ALLOW_DANGER_FULL_ACCESS=true` / `1` の場合のみ許可する。
- `pc.dsbot_run_*`（`start` / `status` / `cancel`）は `PC_BRIDGE_ALLOW_ACTIONS=true` かつ `PC_BRIDGE_ALLOW_DSBOT_AUTO=true` の二重ゲートで公開し、接続先を `127.0.0.1` に固定する。`PC_BRIDGE_DSBOT_API_TOKEN` は 8 文字以上を必須として redaction 対象にし、`parse_http_response` / `decode_chunked_body` のエラー経路も含めて秘密をマスクする。宛先は bot/group allowlist で検証し、`vault-keeper` / `vault_keeper` は設定値に関わらず常に拒否する。
- 監査ログ（`audit.jsonl`）の書き込み失敗は握り潰さず、`stderr` への `WARN:` 出力と失敗カウンタ（`pc.system_status` の `audit_log_failures`）で可視化する。
- **子プロセス環境変数契約**: すべての本番サブプロセス起動は `security::scrubbed_command` を経由し、ブリッジ秘密変数（`PC_BRIDGE_TOKEN` / `PC_BRIDGE_TOKEN_FILE` / `PC_BRIDGE_HA_TOKEN_FILE` / `PC_BRIDGE_NTFY_TOPIC_FILE` / `NTFY_TOPIC` / `PC_CLI_TOKEN` および `PC_BRIDGE_*_{TOKEN,SECRET,KEY,PASSWORD}`、大文字小文字不問）のみを `env::vars_os()` ベースで除去する。非秘密設定（`PC_BRIDGE_ALLOWED_ROOTS` / `PC_BRIDGE_BIND` 等）および DSH/ユーザー環境変数（`DSH_*` / プロバイダ鍵 / `SSH_AUTH_SOCK` / `PATH` 等）は温存する。
- **応答マスク境界**: ツール成功出力（`mcp.rs` の `Ok` 境界および `dsh_run_status` の `stdout` / `stderr`）は既知秘密のみを置換し、コード差分や設定例を破壊しない。`PC_BRIDGE_TOKEN` は起動時に 8 文字以上を強制（Fail-Closed）し常にマスクする。`NTFY_TOPIC` は URL 形式（`https://ntfy.sh/<topic>`）を長さ問わず常にマスクするが、裸文字列置換は一般語句の誤破壊を避けるため 8 文字以上のみ適用する（8 文字未満では裸文字列置換をスキップし起動時 `WARN:` を出すため、運用上は 8 文字以上のランダムなトピック名を使用する）。エラー応答には汎用パターン（`Bearer` / `api_key=` / `token=` 等）および裸のプロバイダ鍵（`sk-...` / `AIza...` / `ghp_...` 等）を含む `redact_secrets` を適用する。DSH 障害理由の永続化時は `http://` / `https://`（大文字小文字不問）を `[REDACTED_URL]` に置換する。
- Unix では `pc.dsh_run_*` のジョブを独立プロセスグループ（`pgid == pid`）で起動し、キャンセル・タイムアウト・シャットダウン時にグループ単位で `TERM` → `KILL` を送出する。加えて Phase 1 として、`systemd-run` が利用可能なら非同期 DSH ジョブを `systemd-run --user --scope`（`MemoryHigh=12G` / `MemoryMax=16G` / `MemorySwapMax=2G` / `OOMPolicy=kill`）で起動し、ユニット名を `JobRecord` に保持してキャンセル・終了・シャットダウン時に `systemctl --user stop <unit>.scope` を best-effort で実行する（`--scope` はクライアントの名前空間を継承するため `PrivateTmp=true` 下の一時 patch / consult auth ファイルも参照可能）。`terminate_child_group` の KILL 後 reap は期限付き `try_wait` で行い、未回収時は自動リースを解放せず TTL まで保持する。`setsid` 等で別セッション/別プロセスグループへ明示的に離脱した子孫プロセスは PGID シグナルによる封じ込め対象外であり、scope またはサービス停止時の systemd cgroup 回収（`KillMode=control-group`）に依存する。

## 運用（デプロイ・ロールバック・ヘルスチェック）

- systemd user unit 雛形: `deploy/pc-bridge-mcp.service.example`（環境変数ファイルは `.env.example` を `~/.config/pc-bridge-mcp/env` にコピーして `chmod 600`。スラッシング防止のため `MemorySwapMax=2G` と `TimeoutStopSec=20` を推奨）
- 失敗通知（任意）: `deploy/pc-bridge-mcp.service.example` と `deploy/dsh-task-queue.service.example` の `[Unit]` に `# OnFailure=notify-failure@%n.service` の例を記載している。通知を有効化する場合は `~/.config/systemd/user/notify-failure@.service`（`%i` で失敗ユニット名を受け取り、`journalctl --user -u %i -n 20` 等を任意の通知手段へ送るテンプレートユニット）を作成したうえで該当行のコメントを外し、`systemctl --user daemon-reload` を実行する。
- `GET /healthz`: プロセス生存確認（`200 {"ok":true}`）
- `GET /readyz`: シャットダウン状態・`PC_BRIDGE_ALLOWED_ROOTS` 全ディレクトリ到達性・`version`・`git_sha`・`audit_log_failures`・`running_jobs`・`active_connections`・`uptime_secs` を返却（正常時 `200 {"ready":true,...}`、不可/終了中 `503 {"ready":false,"reason":"...",...}`）
- 起動時に非秘密の設定サマリ 1 行（バージョン・`git_sha`・bind・許可ルート数・各種フラグ）を `stderr` へ出力する。

### DSH モデル障害分類・`blocked`・通知フォーマット

- **分類対象**: 信頼できる DSH／プロバイダのエラー出力（ジョブの `stderr` および同期 `pc.dsh_ask` の `stderr`）のみを対象にする。`stdout` の任意コード・テスト出力は分類しない。判定は行頭アンカー／構造化形式（`HTTP <status>`、`HTTP/1.1 <status>`、`status code: <status>`、`{"status":<status>}`、`dsh:`／`Error:` 前置き行、行頭のプロバイダエラーコード）に限定し、裸の `contains("410")` / `contains("429")` は使わない。
- **`blocked`（恒久停止）**: `402` 課金（`BillingRequired`）、`401`/`403` 認証（`AuthError`）、`410`／モデル廃止（`ModelUnavailable`）は `dsh-model-health.json`（既定 `~/.config/pc-bridge-mcp/dsh-model-health.json`、`PC_BRIDGE_DSH_MODEL_HEALTH_FILE` で変更可）へ `status: "blocked"` として永続化する。`blocked` は `apply_success` や後続の過渡的失敗（`429`／クォータ）では上書きされず、古い実行中ジョブの完了が新しい課金／認証ブロックを解除しない。`pc.dsh_models` の `health_file` に状態ファイルパス、`requires_manual_reset` にリセット要否を返す。
- **手動リセット**: サーバ停止後または稼働中に `pc-bridge-mcp --reset-blocked-models [MODEL_ID]` を実行する（`MODEL_ID` 省略時は `blocked` の全モデルを `healthy` へ戻す。`PC_BRIDGE_DSH_MODEL_HEALTH_FILE` を尊重）。分類・`blocked` 遷移・無視された古い結果・手動リセットは `stderr` へ構造化ログ（`model=... category=... detail=...`）で出力し、非同期ジョブの `pc.dsh_run_status` には `failure_category` / `failure_detail` を追加する。
- **スキーマ互換性**: 健康状態ファイルは `version: 2` で保存する（`version: 1` は後方互換で読込）。未知の `status` は `Healthy` へ fail-open せず `blocked`（`last_failure_category: "unknown_status"`）として扱い、未対応の `version` は Fail-Closed でエラーにする。旧バイナリへロールバックすると `version: 2` の `blocked` を解釈できず healthy 扱いになるため、ロールバック時は状態ファイルのバックアップ／手動確認を行う。
- **通知ワイヤ形式**: メール件名は従来の `[DSH-DONE] <HARNESS> <status> <job_id> (<repo>)`（`notify_route` / `notify_route_lanes` 時は末尾に `[ROUTE:<TAG>]`）を維持し、モデル障害時のみ末尾へ `[MODEL:<TAG>]` を追加する。本文は通常 6 行の末尾に `model:` / `failure_category:` / `failure_detail:` を追記（計 9 行）。スマホ通知はタイトル `"<LABEL> <status> [<TAG>] (<cwd>)"`（100 文字上限に収まるよう `cwd` を `...` で切り詰め）、本文は従来の `"<job_id> | <elapsed>s exit=<code>"` を維持しモデル障害時のみ末尾へ `" | model=<id> detail=<detail>"` を追加する。

### デプロイ（systemd user service・失敗時自動ロールバック付き）

Linux では稼働中バイナリへの直接上書きで `ETXTBSY`（`Text file busy`）となるため、別ディレクトリでビルドし、実行中の非同期 DSH ジョブが無いこと（`/readyz` の `running_jobs == 0` または `pc.dsh_run_status` の `running_count == 0`）を確認したうえで `stop` → `install` → `start` する。`stop` 後に差し替え・起動・`/readyz`（`git_sha` 照合含む）が失敗した場合は `trap` で自動的に旧バイナリ復旧または再起動を試み、非 0 で終了する。

```bash
set -euo pipefail

# 1. 稼働中バイナリと衝突しない別ディレクトリでビルド（git_sha を明示注入）
BRIDGE_BIND="${PC_BRIDGE_BIND:-127.0.0.1:8088}"
EXPECTED_SHA="$(git rev-parse --short=12 HEAD)"
PC_BRIDGE_GIT_SHA="$EXPECTED_SHA" CARGO_TARGET_DIR=/tmp/pc-bridge-mcp-build cargo build --release --locked

# 2. 停止 → 既存バイナリ退避 → 差し替え → 起動（stop 以降の失敗時は自動復旧＋異常終了）
stopped=0
swapped=0
rolling_back=0

wait_ready() {
  local expected_sha="${1:-}"
  local last_body=""
  for _ in $(seq 1 15); do
    if body="$(curl -sS --connect-timeout 2 --max-time 5 "http://${BRIDGE_BIND}/readyz" 2>&1)"; then
      last_body="$body"
      if printf '%s' "$body" | grep -qF '"ready":true' &&
         { [ -z "$expected_sha" ] || printf '%s' "$body" | grep -qF "\"git_sha\":\"${expected_sha}\""; }; then
        printf '%s\n' "$body"
        return 0
      fi
    else
      last_body="$body"
    fi
    sleep 0.5
  done
  echo "ERROR: /readyz check timed out (last response: ${last_body:-<empty>})" >&2
  return 1
}

rollback() {
  [ "$rolling_back" -eq 1 ] && return 0
  rolling_back=1
  trap - ERR INT TERM HUP
  set +e
  echo "ERROR: deploy interrupted or failed (stopped=$stopped, swapped=$swapped); attempting recovery" >&2
  if [ "$stopped" -eq 1 ]; then
    systemctl --user stop pc-bridge-mcp.service || true
    if [ "$swapped" -eq 1 ]; then
      if [ -x target/release/pc-bridge-mcp.prev ]; then
        install -m 755 target/release/pc-bridge-mcp.prev target/release/pc-bridge-mcp
      else
        echo "ERROR: previous binary target/release/pc-bridge-mcp.prev is missing; manual recovery required" >&2
        exit 1
      fi
    fi
    systemctl --user start pc-bridge-mcp.service
    wait_ready "" >/dev/null || echo "ERROR: service failed to become ready after rollback" >&2
  fi
  exit 1
}
trap rollback ERR INT TERM HUP

systemctl --user stop pc-bridge-mcp.service
stopped=1
if [ -f target/release/pc-bridge-mcp ]; then
  install -m 755 target/release/pc-bridge-mcp target/release/pc-bridge-mcp.prev
fi
mkdir -p target/release
swapped=1
install -m 755 /tmp/pc-bridge-mcp-build/release/pc-bridge-mcp target/release/pc-bridge-mcp
systemctl --user start pc-bridge-mcp.service

# 3. 起動待ちリトライ・git_sha 照合・稼働確認
wait_ready "$EXPECTED_SHA"
systemctl --user is-active pc-bridge-mcp.service
curl -fsS --connect-timeout 2 --max-time 5 "http://${PC_BRIDGE_BIND:-127.0.0.1:8088}/healthz"
trap - ERR INT TERM HUP
```

### ロールバック

```bash
set -euo pipefail
test -x target/release/pc-bridge-mcp.prev
systemctl --user stop pc-bridge-mcp.service
install -m 755 target/release/pc-bridge-mcp.prev target/release/pc-bridge-mcp
systemctl --user start pc-bridge-mcp.service
systemctl --user is-active pc-bridge-mcp.service
curl -fsS --connect-timeout 2 --max-time 5 "http://${PC_BRIDGE_BIND:-127.0.0.1:8088}/readyz"
```

### `pc.atomic_install_binary` のロールバック手順

`pc.atomic_install_binary` で `~/.local/bin/<name>` を更新した場合、旧バイナリは `~/.local/share/pc-bridge-mcp/backups/<name>.prev-<nanos>-<seq>` へ退避される。切り戻す場合は最新の退避ファイルを確認して原子的に戻す:

```bash
set -euo pipefail
NAME="policy-guard"
BACKUP="$(ls -1t "$HOME/.local/share/pc-bridge-mcp/backups/${NAME}.prev-"* | head -n 1)"
test -f "$BACKUP"
install -m 755 "$BACKUP" "$HOME/.local/bin/.${NAME}.rollback.$$"
mv -f "$HOME/.local/bin/.${NAME}.rollback.$$" "$HOME/.local/bin/${NAME}"
```

### dsh-task-queue（Google Tasks ポーラー）

専用の Google Tasks リスト上の `[DSH-QUEUE]` タスクを読み取り専用 `gwscli tasks list_tasks` でポーリングし、ローカル `pc-bridge-mcp` の `pc.dsh_run_start` へ自動投入する補助バイナリです（`gwscli` の書き込み操作を行わないため無人タイマーで HITL 確認に詰まりません）。

- **前提**: `pc-bridge-mcp` 側で `PC_BRIDGE_ALLOW_ACTIONS=true` が有効であり、`gwscli` が読み取り専用認証済みであること。
- **必須設定（Fail-Closed）**: `~/.config/pc-bridge-mcp/env` に専用リスト ID `DSH_TASK_QUEUE_TASK_LIST_ID=<list-id>` を設定する（未設定時はエラー終了）。共有・割り当て済みタスク（`assignmentInfo` 付き）は自動でスキップする。
- **導入**:

```bash
CARGO_TARGET_DIR=/tmp/pc-bridge-mcp-build cargo build --release --locked --bin dsh-task-queue
install -Dm 755 /tmp/pc-bridge-mcp-build/release/dsh-task-queue target/release/dsh-task-queue
cp deploy/dsh-task-queue.service.example ~/.config/systemd/user/dsh-task-queue.service
cp deploy/dsh-task-queue.timer.example ~/.config/systemd/user/dsh-task-queue.timer
systemctl --user daemon-reload
systemctl --user enable --now dsh-task-queue.timer
```

- **停止・ロールバック**: `systemctl --user disable --now dsh-task-queue.timer`
- **状態保持とリカバリ**: 処理済み ID は排他アドバイザリロック（`~/.local/state/dsh-task-queue/.seen.lock`、`0600`）の下で `~/.local/state/dsh-task-queue/seen.json`（`0600`、上限 500 件・`job_id` と `dispatched_at` のみ保存）に記録される。1 回の起動あたり最大 `DSH_TASK_QUEUE_MAX_DISPATCHES_PER_RUN` 件（既定 5 件）まで投入し、残余タスクは次回ポーリングへ繰り越す。`dispatching` のまま 300 秒以上滞留したエントリは `pc.dsh_run_status` / `/readyz` で照合して安全に自動確定または再投入可能化し、判別不能時は Fail-Closed のまま `dsh-task-queue --clear-dispatching <task_id>` で手動解除できる。自動削除（prune）の対象は Google Tasks 側で完了・削除された ID のみとし、未完了タスクが 500 件を超える場合は誤再実行を防ぐため Fail-Closed でエラー停止する（Google Tasks 上で処理済みタスクを完了・削除すれば再開できる）。

### claims.json（クロスハーネス Lease ストア）

`hub.claim_*` の状態は `<hub_root>/state/claims.json` に保存する（`0600`、親ディレクトリ `0700`）。

- **TTL**: 既定 2700 秒、最小 60、最大 14400（`ttl_secs`）。期限切れは読み書き時に破棄
- **上限**: active 256 件、履歴（完了済み冪等レコードおよび `aborted` tombstone）最大 100 件、ファイル 512 KiB（読み書き双方で検証）
- **冪等性・監査**:
  - `already_completed` 判定は `(resource_key, idempotency_key)` かつ `outcome == "completed"` にスコープされる（直近 100 件の履歴内）。`aborted` tombstone は監査履歴に残るが再 acquire をブロックしない
  - `hub.claim_release` で `force: true` を指定した場合、解放者（`released_by`）と `forced: true` を履歴と応答に記録する
  - 同一 `holder` による再 acquire 時は、省略したメタデータ（`idempotency_key` / `base_sha` / `worktree` / `ref`）を既存 lease から継承する
  - `hub.claim_list` は `limit`（既定 100、1〜256）で `active` / `completed` それぞれの返却件数を制限し、`*_total` / `*_truncated` を返す
- **排他**: プロセス内 `Mutex` + OS アドバイザリファイルロック（`<hub_root>/state/.claims.lock`、`0600`、symlink 拒否）+ 一時ファイル `sync_all` & 原子 `rename` により跨プロセス排他を実現する（lock-free CAS ではない）
- **破損時**: version 不一致（`version == 1` 必須）・不正レコード・型不一致・キー不一致は Fail-Closed でエラーになる。`jq . claims.json` で確認し、
  復旧できない場合はサービス停止後に `mv claims.json claims.json.corrupt-$(date +%Y%m%d%H%M%S)` で退避してから再 acquire する
  （退避すると active lease は失われるため、`hub.claim_list` の結果を先に記録する）
- **一時ファイル**: `.claims.json.tmp.*` は 1 時間経過後、起動時および次回保存時に回収される

## 開発

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
