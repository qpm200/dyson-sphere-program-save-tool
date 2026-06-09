# Dyson Sphere Program 存档解密/修改工具

解密和修改戴森球计划 (Dyson Sphere Program) 的元数据 (Property) 存档文件。


## 环境要求
  - Python 3.10 或更高版本
  - 游戏版本 0.10.34.28529 (不同游戏版本可能使用不同的加密方式，谨慎使用)
## 快速开始

```bash
# 解密查看元数据
python decrypt_dsp_property.py "<存档路径>"

# 修改元数据
python decrypt_dsp_property.py "<存档路径>" -u <SteamID64> --set-prod "6001=99999,6002=88888"

# 完整示例
python decrypt_dsp_property.py "D:\Documents\Dyson Sphere Program\Property\<SteamID64>"
```

## 功能

- 解密并查看 Property 文件内容（六种矩阵的生产量/消耗量）
- 修改矩阵数据并回写（自动 MD5F 签名 + 加密）
- 支持文本表格和 JSON 两种输出格式
- 支持单文件和批量目录处理

## 用法

```
python decrypt_dsp_property.py <文件或目录路径> [选项]
```

### 选项

| 参数 | 说明 |
|------|------|
| `-u, --user-id ID` | 手动指定 Steam User ID64（默认从文件名提取） |
| `-j, --json` | JSON 格式输出 |
| `-r, --raw` | 仅解密，输出 `.decrypted.bin` |
| `-v, --verbose` | 详细调试信息 |
| `-p, --pattern` | 批量处理文件匹配模式 |
| `--set-prod ID=VAL[,ID=VAL...]` | 设置生产量，逗号分隔多个值 |
| `--set-cons ID=VAL[,ID=VAL...]` | 设置消耗量，逗号分隔多个值 |
| `-c, --cluster N` | 修改目标集群索引（默认 0） |
| `-o, --output PATH` | 输出文件路径（默认 `原文件名.modified`） |

### 矩阵 Item ID

| ID | 名称 |
|----|------|
| 6001 | 电磁矩阵 |
| 6002 | 能量矩阵 |
| 6003 | 结构矩阵 |
| 6004 | 信息矩阵 |
| 6005 | 引力矩阵 |
| 6006 | 宇宙矩阵 |

### 示例

```bash
# 解密查看
python decrypt_dsp_property.py Property/<SteamID64>

# 批量解密目录
python decrypt_dsp_property.py Property/

# JSON 输出
python decrypt_dsp_property.py Property/<SteamID64> --json

# 修改电磁矩阵生产量为 99999
python decrypt_dsp_property.py Property/<SteamID64> --set-prod 6001=99999

# 逗号分隔批量修改
python decrypt_dsp_property.py file.bin -u <SteamID64> --set-prod "6001=99,6002=88,6003=77"

# 同时修改生产和消耗，输出到指定文件
python decrypt_dsp_property.py file.bin -u <SteamID64> \
    --set-prod "6001=99999,6006=50000" \
    --set-cons "6001=0" \
    -o my_property.bin

# 文件名不是 SteamID 时需手动指定
python decrypt_dsp_property.py backup.bin -u <SteamID64>
```

## 输出示例

```
============================================================
  文件: <SteamID64>
  大小: 769 bytes (0x301)
  类型: property
------------------------------------------------------------
  [密钥计算]
    Steam User ID        = <SteamID64>
    User ID (hex)        = 0xXXXXXXXXXXXXXXXX
    User ID & 0xFFFF     = 0xXXXX (<low16>)
    (User ID >> 32) & 0xFFFF = 0xXXXX (<high16>)
    XOR 运算: 0xXXXX ^ 0xXXXX
    => 密钥 (Key)        = 0xXXXXXXXX (<key>)
------------------------------------------------------------
  [文件头]
    [0x00] Header Zero:  0x00000000 (0)
    [0x04] Version:      0x00000000 (0)
    [0x08] Checksum:     0xXXXXXXXX (存储于文件)
    [0x0C] Data Length:  753 bytes (0x2F1)
------------------------------------------------------------
  [解密过程]
    加密数据偏移:  0x10
    加密数据大小:  753 bytes
    PRNG 算法:     NGPT.Random (Park-Miller LCG, a=48271, m=2147483647)
    加密方式:      XOR 流密码 (对称加密/解密)
    文件校验码:    0xXXXXXXXX (存储于文件)
    计算校验码:    0xXXXXXXXX (解密后计算)
    校验结果:      [OK] 校验码匹配，解密成功!
------------------------------------------------------------
  [解密后结构]
    MD5F Hash:      XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
    Inner Length:   716 bytes
  版本 (Version):      0
  平台 (Platform):     1 (Steam)
  用户ID (UserId):     <SteamID64>
  集群数 (Clusters):   6
  ...
  === 总计 (所有集群) ===
  矩阵类型                       总生产量         总消耗量          总净值
  ------------------ ------------ ------------ ------------
  电磁矩阵 (EM)                  3932         1702         2230
  能量矩阵 (Energy)              3932          796         3136
  结构矩阵 (Structure)           3932            0         3932
  信息矩阵 (Info)                3932            0         3932
  引力矩阵 (Gravity)             3932            0         3932
  宇宙矩阵 (Universe)            3932           10         3922
============================================================
```

## 技术细节

### 加密算法

- **PRNG**：NGPT.Random（Park-Miller MINSTD LCG，参数 a=48271, m=2147483647）
- **密钥**：`(SteamID64 & 0xFFFF) ^ ((SteamID64 >> 32) & 0xFFFF)`
- **加密方式**：XOR 流密码 + 32-bit 校验码
- **签名**：MD5F（DSP 自定义 MD5 变体）

### 文件结构

```
偏移      大小    内容
0x00      4       int32 = 0
0x04      4       int32 = 0      (version)
0x08      4       int32 checksum
0x0C      4       int32 data_length
0x10      N       XOR 加密数据

解密后:
  [MD5F hash string] [int32 inner_len] [cluster data]

cluster data:
  int32 version
  int32 platform
  uint64 userId
  int32 cluster_count
  for each cluster:
      int32 padding
      int64 seedKey
      IDCNT[] productions   (int32 count + pairs of int32 id, int32 count)
      IDCNT[] consumptions  (同上)
```

### 依赖

纯 Python 标准库，无需额外安装。

## 存档位置

```
%USERPROFILE%\Documents\Dyson Sphere Program\Property\<SteamID64>
```

## 安全提示

- 修改前请备份原始文件
- 输出默认写入 `原文件名.modified`，不会覆盖原始文件
- 替换文件前请关闭游戏
