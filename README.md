# zallet-pczt-signer

Minimal PoC signer: generates or loads one secp256k1 key and signs transparent P2PKH inputs in Zallet PCZTs. It can authorize transparent outputs, Sapling outputs, and Ironwood outputs while rejecting shielded spends. It does not construct or broadcast payments.

> 仅用于 disposable regtest。当前实现没有连接节点独立核验 prevout；`policy.json` 必须来自独立可信的付款授权/链上核对流程。不要用于主网或真实资金。

## Key generation and encrypted config

The signer can generate a secp256k1 key and store the encrypted PKCS#8 PEM plus compressed public key in a JSON config. The private key is never printed. The passphrase is prompted twice and is required again when signing. Existing config files are never overwritten.

```bash
cargo run --release --locked -- keygen --config signer-key.json
```

Import the printed `public_key_hex` into the Zallet watch-only account. Zallet returns the network-specific transparent address:

```bash
zallet -d "$NEW_D" rpc z_importaddress "\"$ACCOUNT_UUID\"" "\"$PUBKEY_HEX\"" true
```

Then sign with the encrypted config instead of a PEM path:

```bash
cargo run --release --locked -- sign \
  --pczt "$UNSIGNED" \
  --config signer-key.json \
  --policy "$POLICY" \
  --output "$SIGNED"
```

The previous `--key <PKCS#8 PEM>` option remains available. Back up the encrypted config and keep its passphrase separately; losing either means this key can no longer sign.

## 当前命令

### 1. 从 Zallet 保存 PCZT

`pczt_create` 返回 PCZT 后，若交易含 Sapling 输出，先调用 Zallet `pczt_prove` 完成 proof，再将最终 PCZT 保存为 `unsigned.pczt`。把 JSON-RPC 的 `result` 字符串内容原样保存；也可以保存完整 JSON 对象（包含字符串字段 `pczt`）。本工具接受这两种输入格式。

先解析并查看摘要：

```bash
cargo run --release -- inspect --pczt unsigned.pczt
```

工具显示交易版本、consensus branch ID、expiry height、透明输入 outpoint/金额/scriptPubKey、透明输出、Sapling 输出，以及 Ironwood Action 的非零输出金额、receiver 和 user address。`fee_zat` 是按价值平衡算出的 PCZT 实际手续费；`zip317_fee` 是本 signer 对应 Zallet beta.4 ZIP-317 规则的估算，包含透明、Sapling、Orchard 和 Ironwood action 数。签名时要求实际手续费与该估算完全相同，并仍受 `max_fee_zat` 限制。透明输入估算仅覆盖本 signer 支持的 P2PKH；输入为其他脚本时估算为空且拒绝签名。输入 outpoint 中的 txid 是 PCZT 原始字节顺序，不要自行反转。Zallet `pczt_inspect` 也应单独查看。

### 2. 写独立授权策略

按 `inspect` 的字段填写 `policy.json`。期望输出必须从付款请求/审批记录中独立取得，不能直接把 PCZT 自己报告的输出复制过去后就认为校验完成。

```json
{
  "tx_version": 5,
  "consensus_branch_id": 0,
  "expiry_height": 100,
  "inputs": [
    {
      "prevout_txid_raw_hex": "填写32字节小写hex",
      "prevout_index": 0,
      "value_zat": 100000,
      "script_pubkey_hex": "填写完整P2PKH scriptPubKey hex"
    }
  ],
  "outputs": [
    {
      "value_zat": 90000,
      "script_pubkey_hex": "填写收款和找零的实际scriptPubKey hex"
    }
  ],
  "sapling_outputs": [],
  "ironwood_outputs": [
    {
      "value_zat": 10000,
      "recipient_hex": "填写inspect显示的43字节Ironwood/Orchard receiver hex",
      "user_address": "填写并独立核对且包含该receiver的Regtest Unified Address"
    }
  ],
  "max_fee_zat": 10000
}
```

上面所有值都是格式示例，必须换成你这笔交易的真实授权值；不能照抄这些数值。`outputs` 与 `sapling_outputs` 分别按 PCZT 中各自的顺序列出全部输出，包括找零。非零金额的 Sapling receiver 必须与付款授权中的收款地址解码结果一致。若 PCZT 含 `value_zat: 0` 且 `user_address: null` 的 Sapling 输出，可在 policy 中按原样填写 `"user_address": null`；签名器仍会逐项核对其零金额和完整 `recipient_hex`。`null` 仅允许用于零金额输出。

### 3. 签名

```bash
cargo run --release -- sign \
  --pczt unsigned.pczt \
  --key "$HOME/zec-pczt/external-signer/poc-key.pem" \
  --policy policy.json \
  --output signed.pczt
```

如果 PEM 加密，程序会在终端交互读取密码；不会把密码作为命令行参数。输出文件已存在时命令会失败，不覆盖旧文件。`signed.pczt` 是 base64 签名 PCZT。

实现会检查：

- 交易版本、branch ID、expiry height 与策略一致；
- transparent 输入/输出数量和每项顺序、outpoint、金额、scriptPubKey 精确匹配；
- 没有 Sapling spends 或 Orchard actions；Sapling outputs 与 Ironwood 非零 Action outputs 全部精确匹配 policy；Ironwood proof 必须存在，且 value/note commitments 必须与 Action 字段相符；
- Sapling 输出的 value commitment 和 note commitment 与 PCZT 中的 value、receiver、随机数一致；
- 每个输入都是与 PEM 公钥匹配的 P2PKH；
- Ironwood value sum 必须等于全部 Action 输出净流出，拒绝含 Ironwood shielded spends 的 PCZT；手续费按“透明输入 - 透明输出 + Sapling value_sum + Ironwood value_sum”计算，不为负且不超过策略上限。

签名使用 `pczt::roles::signer::Signer::sign_transparent`，由固定版本 PCZT 库处理透明 sighash 和签名。Signer 不会因为解析成功就盲签。

### 4. 交回 Zallet 并广播

把 `signed.pczt` 文件内容（base64 字符串）传给 Zallet 的 `pczt_inspect`，确认签名状态及输入输出；再按当前 Zallet RPC help 调用 `pczt_extract`。将提取的 raw transaction 通过 Zebra `sendrawtransaction` 广播，并记录 txid、等待区块确认。

若 Zallet RPC CLI 要求 JSON 字符串参数，base64 参数需作为 JSON string 传入，例如：

```bash
zallet -d "$DATADIR" rpc pczt_inspect '"<signed.pczt中的base64内容>"'
```

先在你的 `zallet v0.1.0-beta.4` 环境用本机 `rpc help pczt_extract` 核对提取参数和返回格式。**签名成功不是广播成功；提取成功也不是节点接受。**

## Ubuntu 构建

在 Ubuntu/WSL 项目目录执行：

```bash
sudo apt update
sudo apt install -y build-essential pkg-config libssl-dev
cargo test --locked
cargo build --release --locked
./target/release/zallet-pczt-signer --help
```

Rust 版本要求 1.89 或更新。项目依赖 `pczt 0.10.0`，锁文件固定全部 crates 版本。

## 当前限制和下一步

- 本 PoC 只验证 signer 可以解析兼容 PCZT、校验策略并签一把 PEM 对应的 P2PKH 输入；当前测试只覆盖 P2PKH 脚本派生自检。
- 还没有用用户正在运行的 Zallet regtest PCZT 做真实签名、Zallet 提取、Zebra 广播和确认；这部分才是端到端通过标准。
- 策略内容必须通过独立可信来源核实。当前工具没有 RPC 客户端去 Zebra 查询 prevout，也没有验证交易地址编码与 `scriptPubKey` 的网络前缀对应关系；输出策略必须来自付款授权记录。
- 当前支持透明 P2PKH 输入，可组合透明输出、Sapling 输出与 Ironwood 输出。仍不支持 P2SH 输入花费、Sapling/Orchard/Ironwood shielded spends、Orchard outputs、coinbase shielding、自动 UTXO reservation、重复支付账本、批量 API、HTTP API 或主网。Sapling 与 Ironwood proof 的链上有效性由 Zebra 共识验证；signer 检查 receiver 授权、金额平衡及 value/note commitment，但不独立验证 zk proof。
- 当前依赖 PCZT `0.10.0`；上线前必须确认与实际 Zallet 生成 PCZT 的格式和共识升级兼容，并做完整安全评审。
