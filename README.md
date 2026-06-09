# 戴森球计划 存档解密/修改工具 v2.1

解密和修改《戴森球计划》(Dyson Sphere Program) Property 存档文件，支持 MD5F 签名。

## 环境要求

- Python 3.7+

## 文件位置

```
%USERPROFILE%\Documents\Dyson Sphere Program\Property\<SteamID64>
```

SteamID64 是一个 17 位数字，也是存档文件名。

## 用法

```bash
# 解密查看元数据内容
python decrypt_dsp_property.py <SteamID64文件>

# JSON 格式输出
python decrypt_dsp_property.py <文件> --json

# 仅解密输出原始二进制 (.decrypted.bin)
python decrypt_dsp_property.py <文件> --raw

# 修改矩阵生产量
python decrypt_dsp_property.py <文件> --set-prod 6001=99999

# 修改矩阵消耗量
python decrypt_dsp_property.py <文件> --set-cons 6001=0

# 批量修改
python decrypt_dsp_property.py <文件> --set-prod 6001=99999 --set-cons 6002=5000

# 指定输出路径
python decrypt_dsp_property.py <文件> --set-prod 6001=99999 -o modified.bin

# 手动指定 Steam ID (文件名非数字时)
python decrypt_dsp_property.py renamed.bin --user-id <SteamID64>

# 批量解密目录下所有文件
python decrypt_dsp_property.py Property/
```

## 矩阵 Item ID

| ID   | 名称     |
|------|----------|
| 6001 | 电磁矩阵 |
| 6002 | 能量矩阵 |
| 6003 | 结构矩阵 |
| 6004 | 信息矩阵 |
| 6005 | 引力矩阵 |
| 6006 | 宇宙矩阵 |

## 参数说明

| 参数 | 说明 |
|------|------|
| `path` | 文件或目录路径 |
| `--user-id`, `-u` | 手动指定 Steam User ID64 |
| `--json`, `-j` | JSON 格式输出 |
| `--raw`, `-r` | 仅解密，输出 `.decrypted.bin` |
| `--verbose`, `-v` | 详细调试信息 |
| `--pattern`, `-p` | 批量处理文件匹配模式 |
| `--set-prod` | 设置生产量 `ITEM_ID=COUNT`，可多次使用 |
| `--set-cons` | 设置消耗量 `ITEM_ID=COUNT`，可多次使用 |
| `--cluster`, `-c` | 目标集群索引 (默认 0) |
| `--output`, `-o` | 修改后输出路径 (默认 `原文件名.modified`) |

## 技术细节

### 文件格式

```
偏移      大小    内容
0x00      4       Header Zero (固定 0x00000000)
0x04      4       Version (固定 0x00000000)
0x08      4       Checksum (32-bit 校验码)
0x0C      4       Data Length (加密数据长度)
0x10      N       加密数据
```

加密数据解密后的结构：

```
加密数据解密后:
  [MD5F Hash String]   (.NET BinaryWriter 格式: 1字节长度前缀 + 32字节 UTF-8)
  [Inner Length]       (int32, 小端)
  [Cluster Data]       (内部数据结构)
```

### 密钥派生

```
Key = (UserID & 0xFFFF) ^ ((UserID >> 32) & 0xFFFF)
```

取 Steam 64-bit User ID 的低 16 位和高 16 位（跳过中间 16 位），异或得到 32-bit 密钥。

### 加密算法 — XOR 流密码

对称加密（加解密相同），基于 NGPT.Random 生成密钥流：

1. 用密钥初始化 PRNG
2. 对每个字节：`data[i] ^= prng.range_int(0, 256)`
3. 同时计算 4 字节校验码，由加密前后的累加和/差组合而成：

```
加密前: a  = Σ(原始字节),       a2 = Σ(-原始字节)
加密后: b  = Σ(加密后字节),      b2 = Σ(-加密后字节)
排序后: a = min(a,b), b = max(a,b); a2 = max(a2,b2), b2 = min(a2,b2)
校验码: (a << 24) | (a2 << 16) | (b << 8) | b2
```

解密时用同样流程重算校验码，与文件头中存储的值比对以验证密钥正确性。

### PRNG — NGPT.Random (Park-Miller MINSTD)

Unity 中 `NGPT.Random` 的精确实现，线性同余生成器：

```
seed    = ((seed % 2147483646 + 1) × 48271) mod 2147483647 - 1
output  = seed / 2147483646         (range01, [0, 1))
integer = min + floor((max - min) × output)  (range_int, [min, max))
```

常数：
| 参数 | 值 | 说明 |
|------|-----|------|
| 模数 m | 2,147,483,647 | Mersenne 素数 M₃₁ |
| 乘数 a | 48,271 | Park-Miller 最小标准 |
| 除数 d | 2,147,483,646 | m - 1 |

### MD5F — DSP 自定义哈希

与标准 MD5 (RFC 1321) 有两处差异：

**初始向量 (IV) 差异：**

| 寄存器 | 标准 MD5 | MD5F |
|--------|----------|------|
| A | 0x67452301 | 0x67452301 |
| B | 0xEFCDAB89 | **0xEFDCAB89** |
| C | 0x98BADCFE | 0x98BADCFE |
| D | 0x10325476 | **0x10325746** |

**8 个轮常量 T 被修改 (1-based 索引):**

| 操作# | 标准 MD5 | MD5F |
|-------|----------|------|
| #1 | 0xD76AA478 | **0xE8D7B756** |
| #6 | 0xA8304613 | **0xA8304623** |
| #12 | 0x6B901122 | **0x6B9F1122** |
| #15 | 0x49B40821 | **0x39B40821** |
| #19 | 0xE9B6C7AA | **0xC9B6C7AA** |
| #21 | 0xD62F105D | **0xF61E2562** |
| #24 | 0xE7D3FBC8 | **0xC040B340** |
| #27 | 0x8D2A4C8A | **0x475A14ED** |

最终输出为 32 字符大写十六进制字符串。

### 内部数据结构 (ClusterPropertyData)

```
ClusterPropertyData:
  [4] cluster_version  (int32)
  [4] platform         (int32, 见平台枚举)
  [8] user_id          (uint64)
  [4] cluster_count    (int32)

  每个集群:
    [4] padding        (固定 0)
    [8] seed_key       (int64)
    [4] prod_count     (int32)
    prod_count × [8]   (item_id: int32, count: int32)
    [4] cons_count     (int32)
    cons_count × [8]   (item_id: int32, count: int32)
```

平台枚举：0=Standalone, 1=Steam, 2=WeGame, 3=Epic, 4=Xbox, 5=GOG

### 修改回写流程

1. 解析解密后的数据结构
2. 修改目标集群的生产/消耗值
3. 序列化为二进制 (值为 0 的条目不写入，以匹配原格式)
4. 计算新 MD5F 哈希
5. 构造 `[Hash][InnerLen][InnerData]` 并 XOR 加密
6. 写入 `[0][0][Checksum][DataLen][EncryptedData]` 文件头

## 致谢

- MD5F 算法实现参考 [dspbptk](https://github.com/johndoe31415/dspbptk) (GPL-3.0)
