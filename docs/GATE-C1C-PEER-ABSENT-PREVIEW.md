# C1c 对端缺席实验的离线预览

维护者可以在准备实验之前检查一份**未签署的计划**，确认用途、资源上限和待核实项。预览器只依赖 Python 3 标准库，读取标准输入，打印一行 JSON。无需安装产品、登录节点或提供实验材料。

退出 0 表示草稿形状合格。输出始终带 `"authorization":"none"`。此工具不能签署、配对、预置响应端或启动实验，不改变[现行规程](./GATE-C1C-FIRST-INSTANCES-PROCEDURE.md)的 U6 和 U7。现有双人预批稿继续使用原流程。

## 查看合成示例

从仓库根目录执行。示例中所有摘要均为合成值。Windows PowerShell 下用二进制输入重定向，避免文本管道改变换行和编码。

```powershell
cmd.exe /d /c "python -I -B scripts/c1c-peer-absent-preview.py < internal/v2/fieldc1c/testdata/peer-absent.preview.json"
```

Linux 或 macOS 可以直接重定向。

```sh
python3 -I -B scripts/c1c-peer-absent-preview.py < internal/v2/fieldc1c/testdata/peer-absent.preview.json
```

预览器没有命令行参数。它不会按草稿里的任何值读取文件。`draft_sha256` 取自实际输入的全部字节，包括末尾换行。对同一 JSON 重新排版或转换 LF 与 CRLF 都会改变摘要。

## 如何读报告

| 字段 | 含义 |
| --- | --- |
| `result` | `unsigned_preview` 仅表示符合本版输入约束。`rejected` 表示拒绝，退出 65 |
| `purpose`、`policy` | 仅支持 `peer_absent`，固定隔离测试拓扑标识。要求不启动响应端，在消耗凭据前停止，预期在 `present` 收到 `oob_stream_closed` |
| `limits` | 每轮一次配对、一个路由、一个发起端，最多一个 SSH 子进程，端点 UDP、候选和重试上限为零。这些数值是拟定限制，预览没有测量流量 |
| `declared_build` | 草稿声明的提交、工具链及镜像摘要。两角色声明同一端点镜像，路由使用不同镜像 |
| `hardening_not_implemented` | 尚未落实的降权、系统调用及文件系统隔离、低权限解析。需另行查看原始风险记录 |
| `unverified` | 未核实的风险接受、凭据、单次调用、策略、产物、隔离、基线、停止能力、账本和就绪状态 |
| `independent_review_count` | 固定为 0。预览器不提供独立人员复核 |

环境、材料、工具和风险记录只输入摘要，输出仅保留草稿总摘要及声明的构建信息。报告含构建标识，按私有记录保存。不要提交实际草稿、主机信息、签名或凭据。

## 输入合同

以[合成草稿](../internal/v2/fieldc1c/testdata/peer-absent.preview.json)为字段清单。它是独立的 `winkyou-gate-c1c-peer-absent/1` 草稿，种类固定为 `unsigned_preview`。签发票、旧授权、实例、预览报告都不符合该清单。

- 输入为一个 UTF-8 对象，最多 65536 字节。每层字段集合必须精确匹配。拒绝重复键、额外字段、尾随值、非整数数字、负数和用布尔值替代整数。
- `policy` 和 `limits` 的值与类型固定。`bindings` 中提交为 40 位小写十六进制，摘要为 64 位小写十六进制。工具链格式为 `go1.次版本.补丁号`。声明符合格式不代表已验证文件或可信策略。
- 三项 `hardening` 都必须保留 `not_implemented` 和证据摘要。`root_risk_accepted_by_operator`、`unused_credential_verified`、`single_invocation_verified` 必须显式为 `null`，填入 `true` 或 `false` 均会拒绝。
- 报告不包含用户输入的未知键和值。拒绝时 `class` 给出固定原因或已知字段路径。例如把发包上限改为 1，会得到 `limits.endpoint_udp_packets`。尚未验证的项目必须原样保留，不能把预览结果写回授权记录。

## 回归检查

```sh
go test ./internal/architecture -run '^TestFieldC1cPeerAbsentPreview$' -count=1
go test -tags fieldc1c ./internal/v2/fieldc1c -run '^TestFieldPeerAbsentPreviewCannotIssue$' -count=1
```

第一组检查预览器、输入边界、脱敏、权限隔离及拒绝路径。第二组让现有产品分别以 initiator、responder、router 角色拒绝预览稿和互换版本标签的样本。所有输入均为合成数据。
