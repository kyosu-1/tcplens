# tcplens 設計ドキュメント

- 日付: 2026-07-08
- ステータス: 承認待ち

## 概要

tcplens は、マシン上のTCP接続をeBPFでリアルタイム観測し、接続ごとのレイテンシ・再送・スループットをhtop感覚のTUIで表示する単体バイナリツール。root権限(またはCAP_BPF)で `tcplens` と打つだけで動く。K8s・エージェント・外部依存なし。

### 目的

- 第一目的は **eBPF/カーネルの学習**(kprobe、tracepoint、CO-RE、ring buffer、カーネル内集計)
- 副次的に、ISUCONなどのパフォーマンス調査で「どのプロセスのどの接続が遅いか」を即座に見る実用ツールとする

### 差別化

- `ss`/`netstat`: スナップショットのみ。レイテンシ・再送・レートは見えない
- Netflix bpftop: eBPFプログラム自体の監視であり、TCP接続の観測ではない
- Cilium Hubble: K8s前提。tcplensは単体マシンで完結
- netsniff-ng flowtop: conntrackベース。tcplensはkprobe/tracepointでRTT・再送まで取る

### MVPスコープ

TCPのみ(IPv4/IPv6)。DNS・HTTPはロードマップ参照。

## アーキテクチャ

```
┌─────────────────────────────────────┐
│ TUI (Go / bubbletea)                │  表示・ソート・フィルタ
├─────────────────────────────────────┤
│ Collector (Go / cilium/ebpf)        │  マップのポーリング + イベント受信
│                                     │  接続テーブルの管理・集計
├─────────────────────────────────────┤
│ eBPF programs (C / CO-RE / libbpf)  │  カーネル内でのイベント捕捉・集計
└─────────────────────────────────────┘
```

原則: **集計はカーネル、解釈はユーザー空間**。カーネル内では加算のみ行い、レート計算や表示用の解釈はCollectorが行う。

### eBPF側(C, CO-RE)

3つのフックで観測する:

1. **接続ライフサイクル**: `sock:inet_sock_set_state` トレースポイント。TCP状態遷移(SYN_SENT→ESTABLISHED→CLOSE)を捕捉し、接続の開始/終了イベントをring buffer経由でユーザー空間へ送る。SYN_SENT→ESTABLISHEDの経過時間からハンドシェイクレイテンシを計測する
2. **再送**: `tcp:tcp_retransmit_skb` トレースポイント。接続ごとの再送回数をハッシュマップでカウント
3. **スループットとRTT**: `tcp_sendmsg` / `tcp_cleanup_rbuf` へのkprobeで送受信バイト数を集計。`struct tcp_sock` の `srtt_us`(平滑化RTT)をCO-REで読む

注意: PID/commの取得は必ずプロセスコンテキストで動くフック(`tcp_sendmsg` 等)で行う。`inet_sock_set_state` や `tcp_retransmit_skb` はsoftirqコンテキストで発火しうるため、そこでの `bpf_get_current_pid_tgid()` は信頼できない。

### マップ設計

- `conn_stats`: `struct sock *` をキーにした per-connection 統計(送受信バイト数・再送数・srtt・PID・comm・4タプル)のハッシュマップ。エントリ上限は65536で固定
- `events`: 接続開始/終了イベント用 ring buffer
- `dropped`: `conn_stats` が満杯で挿入をあきらめた回数のカウンタ

### ユーザー空間側(Go)

- **Collector**: 1秒間隔で `conn_stats` を読み出し、前回値との差分からレート(bytes/sec)を計算。ring bufferイベントで接続テーブルへの追加・削除を行う。集計ロジックはeBPFに依存しない純粋なGoコードとして分離する
- **TUI**: bubbletea + lipgloss。下記UI参照
- **JSONモード**: `--json` で1秒ごとにNDJSONを標準出力へ。テスト・スクリプト連携用

## UI

htop風の1画面構成:

```
 tcplens — 42 conns | retrans 3/s | ▲ 1.2 MB/s ▼ 4.5 MB/s
 ──────────────────────────────────────────────────────────
 PID    PROCESS   LADDR:PORT        RADDR:PORT        STATE   RTT    RETX  ▲TX/s   ▼RX/s
 1234   mysqld    10.0.0.5:3306     10.0.0.8:52310    ESTAB   0.4ms  0     12KB    340KB
 5678   nginx     10.0.0.5:443      203.0.113.9:33812 ESTAB   48ms   12    890KB   45KB
```

- ソート列切替(RTT/再送/スループット)、プロセス名・ポートでのフィルタ
- 接続選択で詳細ビュー(履歴スパークライン)
- 接続はプロセス(PID/comm)に紐付けて表示する

## ビルド・開発環境

- `bpf2go`(cilium/ebpf付属)でCのeBPFプログラムをコンパイルしGoコードに埋め込む。成果物は単体バイナリ
- CO-RE + BTF前提。サポートラインはカーネル5.10+(BTF有効ディストロ)
- 開発はmacOSホスト + **Lima** のLinux VM(Ubuntu 24.04 / カーネル6.8)。`lima.yaml` とMakefileを同梱し、`make vm` → `make run` で起動〜実行まで一本道にする
- CIはGitHub Actions ubuntu-latest(実カーネルでロード可能)

## エラーハンドリング

- **起動時環境チェック**: 権限不足(root/CAP_BPFなし)、BTF非対応、古いカーネルを検出したら、verifierエラーを生で吐かず「何が足りないか・どう直すか」を明示するメッセージで終了する
- **部分的degradation**: 一部フックのアタッチ失敗時は該当列を「-」表示にして継続。全フック失敗時のみ終了
- **マップ溢れ**: 満杯時はカーネル側で挿入をドロップし `dropped` を加算。TUIヘッダに「tracking 65536/65536 (dropped: N)」と表示する

## テスト戦略

- **ユニットテスト(Go)**: Collectorの差分計算・レート算出・接続テーブル管理をeBPF非依存でテスト
- **統合テスト**: 実カーネル上でテストがローカルサーバへ接続し既知バイト数を送受信 → `--json` 出力に正しい値が現れることをアサート。GitHub Actions上でsudo実行
- **再送テスト**: `tc netem` でパケットロスを注入し、RETXカウンタの増加を確認

## ロードマップ(MVP後)

- v0.2: DNSレイテンシ(UDP + DNSパース)
- v0.3: HTTP/1.1のエンドポイント別レイテンシ(uprobe またはソケットデータパース)
- 将来: `--prometheus` エクスポータモード

## 決定事項の記録

- 言語: ユーザー空間はGo(cilium/ebpf)、eBPF本体はC(CO-RE)
- 名前: `tcplens`(`flowtop` はnetsniff-ngと、`conntop` は既存プロジェクトと衝突するため回避)
- MVPはTCPのみ。L7は後続バージョン
- MVPの接続テーブル更新は conn_stats マップの1秒ポーリング差分で行う。ring bufferイベント(open/close, handshake_ns)はProbe APIとして提供しスモークテストで検証するが、Collectorへの配線はv0.2以降とする
