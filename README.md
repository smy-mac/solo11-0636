# suffix-name-messages

用于局域目录查询程序的二进制消息库和本地转换工具。名字由不可变的原始字节标签构成，区分大小写，允许任意字节，空元组表示根。问题和资源记录按原顺序保存，允许重复项。本项目使用自有格式，适用于 Python 3.11 及以上的 POSIX 环境，无第三方依赖或 DNS 协议兼容承诺。

## 快速使用

在仓库根目录运行以下命令。

```sh
python3 -B - <<'PY' > /tmp/directory.raw
import sys
from suffix_name_messages import Message, Question, Record, encode
message = Message((Question((b'x', b'Lab'), 2), Question((b'y', b'Lab'), 3)),
                  (Record((b'x', b'Lab'), 1, (b'Lab',)),))
sys.stdout.buffer.write(encode(message, compressed=False))
PY
python3 -B -m suffix_name_messages encode /tmp/directory.raw -o /tmp/directory.snm
python3 -B -m suffix_name_messages verify /tmp/directory.snm
python3 -B -m suffix_name_messages decode - -o /tmp/directory.restored < /tmp/directory.snm
cmp /tmp/directory.raw /tmp/directory.restored
```

成功时 stdout 上的 JSON 包含 `frames`、`input_bytes`、`output_bytes`、`raw_bytes` 和 `sha256`。`sha256` 针对规范原始流，`raw_bytes` 是其长度。`verify` 只检查压缩流，`output_bytes` 为 0。失败时退出码非零，stderr 格式为 `<类别> at <绝对字节偏移>`。用法错误由参数解析器处理。

`encode(message, compressed=True)` 返回一个压缩帧，传 `compressed=False` 返回原始帧。`Decoder(receiver, compressed=True)` 通过 `feed(bytes_like)` 接收片段，真实 EOF 时调用 `finish()`。对象、记录和问题使用冻结的数据类，名字和区段使用元组。接收器同步执行，每次至多在当前调用栈上交付一帧。进程没有工作队列或后台编解码线程。接收器返回才继续处理输入，其执行时间由调用者控制。处理过程中拒绝重入 `feed`、`finish` 或 `reset`。接收器抛出的普通异常以 `receiver` 报告，并保留原异常作为 cause。失败后及成功结束后，必须调用 `reset(new_receiver)` 才能处理新流。重置清空帧、预算及偏移，沿用实例的原始或压缩模式。已交付的有效前帧保持有效。

## v1 字节格式

流含 1 至 4096 帧，两种表示各以其固定魔数标识。每帧独立，所有定宽整数均无符号小端。

| 字段 | 大小 | 内容 |
| --- | --- | --- |
| 魔数 | 4 | 压缩 `SNM1` 或原始 `SNR1` |
| 版本 | 1 | `01` |
| 总长 | 4 | 包含头部和 CRC，17 至 65535 字节 |
| 问题数、记录数 | 各 2 | 各 0 至 128 |
| 问题区 | 可变 | 每项为名字、u16 查询类型 |
| 记录区 | 可变 | 每项为所有者名字、u16 类型、u16 线上载荷长、载荷 |
| CRC32 | 4 | `zlib.crc32`，覆盖从魔数到 CRC 前一字节 |

类型 1 的载荷必须恰为一个名字，其他类型的载荷是 0 至 4096 字节的不透明数据。正文精确耗尽，EOF 必须位于帧边界。每名最多 16 个标签，展开为字面编码后含根终止符最多 255 字节。

名字由零个或多个字面标签和一个终止记号组成。`01`–`3f` 表示后随 1–63 字节标签。`00` 表示结束。压缩帧还允许 `80` 后跟 u16 帧内偏移并结束当前名字。偏移以魔数首字节为零，必须小于当前 `80` 的位置，只能指向本帧某个已经完成的名字中真实出现的字面标签长度字节。指针、终止记号、头、其他字段、标签内部和未知载荷都不入表。嵌套名字准确耗尽整个载荷后才登记。每个目标保存其完整展开后缀与跳数，新引用在该跳数上加一，最多 8 次。纯字面名字的跳数为零。

压缩编码按问题、记录所有者及类型 1 载荷在线上的次序进行。选择可严格节省空间且跳数合规的候选中标签数最多的后缀，平局选最小偏移。编码器为可引用后缀登记最早的合规字面偏移。原始编码全用字面表示。解码可接受其他合法表示，产出相同的原始对象。上述示例的完整压缩帧为 `534e4d31012b000000020001000178034c61620002000179800f000300800d0001000300800f002a1e5d43`。第二个问题引用偏移 15，记录的所有者引用 13，载荷引用 15。

原始展开长度按每次名字出现计入，每帧最多 65535 字节，线上流与规范原始流均最多 32 MiB。帧缓冲最多 65535 字节，CLI I/O 块最多 64 KiB，暂存文件最多 32 MiB。每帧最多解析 384 个名字，每个最多登记 16 个目标，每个目标最多保留 16 个标签引用。指针解析通过表直接取得此前验证的后缀，单次查找无递归遍历。增量接口保留当前帧及其解析所需对象，接收器自行决定是否长期保存已交付对象。

### 诊断顺序

在接收下一字节时先检查线上流字节上限，再检查帧数上限。收齐 13 字节头后按魔数、版本、总长、问题数、记录数顺序检查头。随后等待声明的帧长度，优先检查 CRC，再按线序检查正文，最后检查展开流上限并交付。物理 EOF 在未收齐头或已通过头检查但未收齐帧时报告 `truncated`，偏移为 EOF。零帧零字节为 `empty`。即使后面还有其他冲突，也以先检测到的错误为准。

固定字段错误指向字段首字节。指针错误指向 `80`，CRC 错误指向 CRC 字段起点。名字耗尽边界时指向需要读下一个记号的位置，名字合法但嵌套字段剩余字节时指向第一多余字节。展开帧超限指向使预算超限的字段，展开流超限指向当前帧起点。分块方式不影响诊断。非寻址 stdin 在 60 秒内须抵达真实 EOF，超时为 `input_timeout`。普通本地文件按有限字节预算处理。

## 文件发布和恢复

调用者应控制本地父目录。工具对目标名取得非阻塞排他锁，再检查已有目标类型和输入文件身份。大小写折叠和 Unicode NFC 等价的名称共用一把锁。锁文件长期保留以维持同一锁 inode，退出或强杀后由内核释放锁。只在持锁时回收对应的私有暂存，暂存须是当前用户拥有、权限 `0600` 且单链接的普通文件。禁止保留前缀 `.snm-v1-` 作为目标名。输入保持同一打开的文件描述符，普通文件在发布前比较身份、大小和修改时间；调用者应避免并发原地写入。

转换完并验证真实 EOF 后，以生产解码器读回暂存，核对帧数、字节数和规范原始流 SHA-256。依次执行暂存文件同步、同目录原子替换、父目录同步。替换前失败保留原目标。若返回 `publication_uncertain`，替换已发生而目录同步失败，可重新打开目标核对内容。压缩目标可用 `verify` 检查，原始目标可计算文件 SHA-256，并与源文件的规范原始流摘要比较。依靠本地文件系统提供同目录原子重命名与正确的文件及目录同步语义。发生强杀后可用稳定输入重新运行相同命令。

## 分片队列交换与补传

`suffix_name_messages.shards` 在有序流解码器之外提供面向本地分片队列的发送、收件与补传接口。队列由调用方已有设施承担，库只定义片段信封与收件状态机；不使用磁盘暂存，不创建线程。

- `Fragment(slot, delivery_id, offset, data)`：一个片段携带固定槽位 `0..3`、槽位内严格递增的无符号 64 位投递号、帧内零基字节偏移和原始字节。
- `ShardSender(frame, *, slot, delivery_id, max_payload)`：构造时用完整 v1 校验确认输入恰好是一帧合法 `SNM1`（也接受 `SNR1`），随后 `fragments()` 按 `1..2048` 的片长上限输出连续片段。原始帧逐字节保留，合法的非规范指针表示不会被重编码。`resend(request)` 直接消费收件方请求，只重发所请求区间的原有字节并继续遵守片长上限；身份不符、区间越界或请求非法时在产出任何片段前拒绝。
- `ShardReceiver(on_delivery=...)`：四个固定槽位。每次投递必须显式 `open_delivery(slot, delivery_id, total_length)`；槽位已有未结束投递时抛 `SlotBusy`，超出 `65,664` 字节线路数据额度时抛可重试的 `ShardSpaceRetry`（`retryable=True`，已有有效字节保留）。`receive_fragment(fragment)` 返回 `stored`/`duplicate`/`delivered`/`stale`/`unknown`/`rejected` 结果：任意位置先到均可；同内容重叠可重复接收，异内容重叠报 `overlap_conflict`，范围越过声明总长报 `fragment_bounds`，均拒绝该投递并释放数据；字节齐后执行完整 v1 校验，格式错误以 `FormatError(category, offset)` 带回原有类别和帧内零基偏移（如正确 CRC 下的非法指针仍为 `pointer`），通过且与声明总长相符才交付一次。已结束投递号的旧片/重送返回 `stale`，不重复交付也不影响当前投递。`cancel(slot, delivery_id=None)` 主动撤销并释放。
- `repair_request(slot, delivery_id)` 返回 `RepairAnswer`：未结束时给出至多两个非空、互不重叠的半开区间（取当前最早的两个缺失 run），补齐后再次询问返回 `ended`。`RetransmitRequest` 构造时即校验区间形状。

典型往返：

```python
from suffix_name_messages import ShardSender, ShardReceiver, Fragment

frame = open('/tmp/receipt.snm', 'rb').read()          # 单个完整 SNM1 v1 帧
receiver = ShardReceiver(on_delivery=lambda d: deliveries.append(d))
receiver.open_delivery(0, 1, len(frame))                # 队列元数据：槽位/投递号/总长
sender = ShardSender(frame, slot=0, delivery_id=1, max_payload=64)
for fragment in sender.fragments():                     # 调用方把 fragment 放入本地队列
    receiver.receive_fragment(fragment)                # 队列可乱序、重送、丢片
while True:                                             # 队列暂时无片时询问补传
    answer = receiver.repair_request(0, 1)
    if answer.ended:
        break
    for fragment in sender.resend(answer.request):      # 仅重发请求区间内字节
        receiver.receive_fragment(fragment)
```

收件器为所有未结束投递按声明总长预留连续缓冲（空位计入 `storage_bytes`/`storage_peak`，默认上限 `65,664`，恰为 65,535 + 三个 43 字节）；重复片段就地比对、不保留副本；每个槽位只保留最新已结束投递号，状态不随重复片段、已结束投递数或无效请求数增长。收齐校验时的整帧临时副本属于允许的当前帧工作空间。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir /tmp/snm-report
python3 -B tools/verify_shards.py --report-dir /tmp/snm-shard-report
```

`tools/verify_shards.py` 是分片交换的固定离线对照：单个 Python 进程内交错驱动四个槽位，夹具与到达顺序固定、无随机输入。槽位 0 是 65,535 字节合法 SNM1 大帧（无问题项；16 条所有者为根、类型 42 的记录，载荷全为 `0x78`，前 15 条各 4,096 字节、末条 3,998 字节），精确扣下 `[0,13)`、`[113,114)`、`[314,315)` 三段，其余 64 字节网格片段按固定 10 位位反序乱序到达，并插入固定的同内容重送与已结束小槽位旧片；槽位 1..3 各送一份 README 的 43 字节黄金帧 `oracle.GOLD`（片长上限 16，固定乱序）。三个小帧按槽位 1、2、3 先于大帧交付，交付对象与 `GOLD_OBJECT` 及独立 `oracle` 原始解释核对，大帧另经 SNR1 改标注重算 CRC 后由独立解释器核对。修复阶段只使用收件方发出的请求：第一次请求含 `[0,13)` 与 `[113,114)`，第二次含 `[314,315)`，确定性结果为 **2 次请求、补传实际携带 15 个帧字节、待收存储峰值 65,664**（验收上限分别为 2、215、65,664）；对照组用单个 `[0,65535)` 请求完整重送，携带 65,535 字节。脚本先运行全部 unittest（含 `tests/test_shards.py` 的冲突重叠、正确 CRC 下非法引用、失败后同槽位高号重试、旧片迟到、资源额度与多洞补传等用例），再做一轮进程内预热和三轮全新进程测量，报告取三轮请求次数、补传字节数与存储峰值的最大值，并写入 `report.json`、日志和 `report.sha256`。脚本记录 cgroup 的 `cpu.max`、`memory.max`、`pids.max`（验收环境固定为 2 CPU、2,048 MiB、128 PID）。

基线脚本在临时源码副本编译检查并运行测试。测试会分别在实际 encode 和 decode 子进程同步完暂存、即将替换的屏障处发送 `SIGKILL`，断言旧目标字节未变，再重启正式入口验收输出。固定种子每轮产生两个独立工作进程的三类输入，每类 128 帧。一次预热后测三轮，计时从同时放行到最后一个工作进程完成发布。输入预置与独立原始格式验收位于计时窗外。报告取各轮吞吐中位数并使用 `wait4` 记录工作 PID 的生命周期峰值 RSS，取六个实测进程中的最大值。最后一行 JSON 包含全部测试 stdout/stderr、运行时信息和逐轮数据。镜像名与摘要可以由执行环境通过 `SNM_BASELINE_IMAGE`、`SNM_BASELINE_IMAGE_DIGEST` 传入，缺失时记录为 `unknown`。
