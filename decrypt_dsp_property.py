#!/usr/bin/env python3
r"""
戴森球计划 (Dyson Sphere Program) 存档解密/修改工具 v2.1

支持的存档类型:
  - Property (元数据)     : %USERPROFILE%\Documents\Dyson Sphere Program\Property\<SteamID64>

功能:
  - 解密查看元数据内容
  - 修改矩阵生产量/消耗量并回写 (支持 MD5F 签名)
  - JSON / 文本表格 / 原始二进制 多种输出格式

用法:
  python decrypt_dsp_property.py <文件路径>                    # 解密查看
  python decrypt_dsp_property.py <文件路径> --set-prod 6001=99999  # 修改生产量
  python decrypt_dsp_property.py <文件路径> --set-cons 6001=0      # 修改消耗量
  python decrypt_dsp_property.py <文件路径> --output new.bin       # 输出到指定文件
  python decrypt_dsp_property.py <文件路径> --json                 # JSON 格式
  python decrypt_dsp_property.py <目录路径>                        # 批量解密
"""

import struct
import sys
import os
import io
import gzip
import json
import argparse
import glob as glob_module
from typing import Optional, Dict, List, Tuple, Any


# ============================================================
# DysonSphereMD5 — DSP 自定义 MD5F 哈希算法
# 来源: dspbptk (GPL-3.0) https://github.com/johndoe31415/dspbptk
# ============================================================

class DysonSphereMD5:
    """DSP 使用的自定义 MD5 算法 (MD5F 变体)

    与标准 MD5 的区别:
      - 初始向量 IV_B = 0xefdcab89 (标准: 0xefcdab89)
      - 初始向量 IV_D = 0x10325746 (标准: 0x10325476)
      - 8 个轮函数常量被修改 (操作 #1, 6, 12, 15, 19, 21, 24, 27)
    """

    @staticmethod
    def _f(x, y, z): return (x & y) | (~x & z)
    @staticmethod
    def _g(x, y, z): return (x & z) | (y & ~z)
    @staticmethod
    def _h(x, y, z): return x ^ y ^ z
    @staticmethod
    def _i(x, y, z): return y ^ (x | ~z)
    @staticmethod
    def _rol(x, s): return ((x << s) | (x >> (32 - s))) & 0xFFFFFFFF

    # MD5F 初始向量
    _IV = (
        0x67452301, 0xEFDCAB89, 0x98BADCFE, 0x10325746,
    )

    # 64 轮操作 (a,b,c,d,k,s,T,op) — 其中8个已按 MD5F 修正
    _ROUNDS = [
        (0,1,2,3, 0, 7,0xD76AA478,_f),(3,0,1,2, 1,12,0xE8D7B756,_f),
        (2,3,0,1, 2,17,0x242070DB,_f),(1,2,3,0, 3,22,0xC1BDCEEE,_f),
        (0,1,2,3, 4, 7,0xF57C0FAF,_f),(3,0,1,2, 5,12,0x4787C62A,_f),
        (2,3,0,1, 6,17,0xA8304623,_f),(1,2,3,0, 7,22,0xFD469501,_f),
        (0,1,2,3, 8, 7,0x698098D8,_f),(3,0,1,2, 9,12,0x8B44F7AF,_f),
        (2,3,0,1,10,17,0xFFFF5BB1,_f),(1,2,3,0,11,22,0x895CD7BE,_f),
        (0,1,2,3,12, 7,0x6B9F1122,_f),(3,0,1,2,13,12,0xFD987193,_f),
        (2,3,0,1,14,17,0xA679438E,_f),(1,2,3,0,15,22,0x39B40821,_f),

        (0,1,2,3, 1, 5,0xF61E2562,_g),(3,0,1,2, 6, 9,0xC040B340,_g),
        (2,3,0,1,11,14,0x265E5A51,_g),(1,2,3,0, 0,20,0xC9B6C7AA,_g),
        (0,1,2,3, 5, 5,0xD62F105D,_g),(3,0,1,2,10, 9,0x02443453,_g),
        (2,3,0,1,15,14,0xD8A1E681,_g),(1,2,3,0, 4,20,0xE7D3FBC8,_g),
        (0,1,2,3, 9, 5,0x21F1CDE6,_g),(3,0,1,2,14, 9,0xC33707D6,_g),
        (2,3,0,1, 3,14,0xF4D50D87,_g),(1,2,3,0, 8,20,0x475A14ED,_g),
        (0,1,2,3,13, 5,0xA9E3E905,_g),(3,0,1,2, 2, 9,0xFCEFA3F8,_g),
        (2,3,0,1, 7,14,0x676F02D9,_g),(1,2,3,0,12,20,0x8D2A4C8A,_g),

        (0,1,2,3, 5, 4,0xFFFA3942,_h),(3,0,1,2, 8,11,0x8771F681,_h),
        (2,3,0,1,11,16,0x6D9D6122,_h),(1,2,3,0,14,23,0xFDE5380C,_h),
        (0,1,2,3, 1, 4,0xA4BEEA44,_h),(3,0,1,2, 4,11,0x4BDECFA9,_h),
        (2,3,0,1, 7,16,0xF6BB4B60,_h),(1,2,3,0,10,23,0xBEBFBC70,_h),
        (0,1,2,3,13, 4,0x289B7EC6,_h),(3,0,1,2, 0,11,0xEAA127FA,_h),
        (2,3,0,1, 3,16,0xD4EF3085,_h),(1,2,3,0, 6,23,0x04881D05,_h),
        (0,1,2,3, 9, 4,0xD9D4D039,_h),(3,0,1,2,12,11,0xE6DB99E5,_h),
        (2,3,0,1,15,16,0x1FA27CF8,_h),(1,2,3,0, 2,23,0xC4AC5665,_h),

        (0,1,2,3, 0, 6,0xF4292244,_i),(3,0,1,2, 7,10,0x432AFF97,_i),
        (2,3,0,1,14,15,0xAB9423A7,_i),(1,2,3,0, 5,21,0xFC93A039,_i),
        (0,1,2,3,12, 6,0x655B59C3,_i),(3,0,1,2, 3,10,0x8F0CCC92,_i),
        (2,3,0,1,10,15,0xFFEFF47D,_i),(1,2,3,0, 1,21,0x85845DD1,_i),
        (0,1,2,3, 8, 6,0x6FA87E4F,_i),(3,0,1,2,15,10,0xFE2CE6E0,_i),
        (2,3,0,1, 6,15,0xA3014314,_i),(1,2,3,0,13,21,0x4E0811A1,_i),
        (0,1,2,3, 4, 6,0xF7537E82,_i),(3,0,1,2,11,10,0xBD3AF235,_i),
        (2,3,0,1, 2,15,0x2AD7D2BB,_i),(1,2,3,0, 9,21,0xEB86D391,_i),
    ]

    def __init__(self):
        self._a, self._b, self._c, self._d = self._IV
        self._buffer = bytearray()
        self._length = 0
        self._done = False
        self._digest: Optional[bytes] = None

    def _process_block(self, block: bytes):
        state = [self._a, self._b, self._c, self._d]
        x = [int.from_bytes(block[4*i:4*(i+1)], 'little') for i in range(16)]
        for a_i, b_i, c_i, d_i, k, s, T, op in self._ROUNDS:
            val = (state[a_i] + op(state[b_i], state[c_i], state[d_i]) + x[k] + T) & 0xFFFFFFFF
            state[a_i] = (state[b_i] + self._rol(val, s)) & 0xFFFFFFFF
        self._a = (self._a + state[0]) & 0xFFFFFFFF
        self._b = (self._b + state[1]) & 0xFFFFFFFF
        self._c = (self._c + state[2]) & 0xFFFFFFFF
        self._d = (self._d + state[3]) & 0xFFFFFFFF

    def update(self, data: bytes):
        self._buffer += data
        self._length += len(data)
        while len(self._buffer) >= 64:
            self._process_block(bytes(self._buffer[:64]))
            self._buffer = self._buffer[64:]
        return self

    def _finalize(self):
        if self._done:
            return
        self._done = True
        # 补位: 0x80 + zeros, 最后8字节为原始长度(bits)
        bit_len = self._length * 8
        self._buffer.append(0x80)
        while (len(self._buffer) + 8) % 64 != 0:
            self._buffer.append(0)
        self._buffer += struct.pack('<Q', bit_len)
        for i in range(0, len(self._buffer), 64):
            self._process_block(bytes(self._buffer[i:i+64]))
        self._digest = struct.pack('<4I', self._a, self._b, self._c, self._d)

    def digest(self) -> bytes:
        self._finalize()
        return self._digest

    def hexdigest(self) -> str:
        return self.digest().hex()


def md5f(data: bytes) -> str:
    """计算 DSP MD5F 哈希值 (大写十六进制)"""
    return DysonSphereMD5().update(data).hexdigest().upper()


# ============================================================
# NGPT.Random - Park-Miller MINSTD LCG
# ============================================================

class NGPRandom:
    """NGPT.Random 的精确 Python 实现 (Park-Miller 线性同余生成器)

    公式: seed = ((seed % 2147483646 + 1) * 48271 % 2147483647) - 1
    """

    M_MOD = 2147483646
    M_MUL = 48271
    M_PRIME = 2147483647

    def __init__(self, seed: int):
        self.seed = seed & 0xFFFFFFFF

    def range01(self) -> float:
        """返回 [0, 1) 范围的 double"""
        val = (self.seed % self.M_MOD + 1) * self.M_MUL % self.M_PRIME
        val = val - 1
        self.seed = val & 0xFFFFFFFF
        return self.seed / self.M_MOD

    def range_int(self, min_val: int, max_val: int) -> int:
        """返回 [min_val, max_val) 范围的整数 (与 Unity Random.Range int 重载一致)"""
        if min_val > max_val:
            min_val, max_val = max_val, min_val
        return min_val + int((max_val - min_val) * self.range01())


# ============================================================
# 加密 / 解密核心
# ============================================================

def get_key(user_id: int) -> int:
    """从 Steam User ID 计算加密密钥"""
    return (user_id & 0xFFFF) ^ ((user_id >> 32) & 0xFFFF)


def encrypt_decrypt(key: int, data: bytearray) -> int:
    """Kit.EncryptDecrypt 的精确 Python 实现

    XOR 流密码，对称操作（加解密相同）。
    返回 32-bit 校验码。
    """
    rng = NGPRandom(key)
    a = rng.range_int(0, 256) & 0xFF
    a2 = rng.range_int(0, 256) & 0xFF
    b, b2 = a, a2

    for i in range(len(data)):
        a = (a + data[i]) & 0xFF
        a2 = (a2 - data[i]) & 0xFF
        data[i] ^= (rng.range_int(0, 256) & 0xFF)
        b = (b + data[i]) & 0xFF
        b2 = (b2 - data[i]) & 0xFF

    if a > b:
        a, b = b, a
    if a2 < b2:
        a2, b2 = b2, a2

    return (a << 24) | (a2 << 16) | (b << 8) | b2


# ============================================================
# 二进制 I/O 辅助
# ============================================================

def read_binarywriter_string(data: bytes, offset: int) -> Tuple[str, int]:
    """读取 .NET BinaryWriter 写入的字符串 (1字节长度前缀 + UTF-8)"""
    length = data[offset]
    offset += 1
    s = data[offset:offset + length].decode('utf-8', errors='replace')
    offset += length
    return s, offset


# ============================================================
# 文件类型 & 数据结构
# ============================================================

class DSPFileType:
    PROPERTY = "property"
    ACHIEVEMENT = "achievement"
    UNKNOWN = "unknown"


FILE_HEADER_SIZE = 16  # 4×int32

MATRIX_NAMES = {
    6001: "电磁矩阵 (EM)",
    6002: "能量矩阵 (Energy)",
    6003: "结构矩阵 (Structure)",
    6004: "信息矩阵 (Info)",
    6005: "引力矩阵 (Gravity)",
    6006: "宇宙矩阵 (Universe)",
}
MATRIX_IDS = list(range(6001, 6007))  # 矩阵 Item ID 范围

PLATFORM_NAMES = {
    0: "Standalone",
    1: "Steam",
    2: "WeGame",
    3: "Epic",
    4: "Xbox",
    5: "GOG",
}


def detect_file_type(filepath: str) -> str:
    """根据文件路径检测存档类型"""
    parent = os.path.basename(os.path.dirname(os.path.abspath(filepath))).lower()
    if parent == "property":
        return DSPFileType.PROPERTY
    elif parent == "achievement":
        return DSPFileType.ACHIEVEMENT
    return DSPFileType.PROPERTY  # 默认按 Property 处理


def extract_user_id(filepath: str) -> Optional[int]:
    """从文件名提取 Steam User ID"""
    filename = os.path.basename(filepath)
    try:
        return int(filename)
    except ValueError:
        return None


# ============================================================
# 文件解析
# ============================================================

def parse_file_header(data: bytes) -> Dict[str, Any]:
    """解析 16 字节文件头"""
    return {
        "header_zero": struct.unpack('<I', data[0:4])[0],
        "version": struct.unpack('<I', data[4:8])[0],
        "checksum": struct.unpack('<I', data[8:12])[0],
        "data_length": struct.unpack('<I', data[12:16])[0],
    }


def decrypt_file(data: bytes, user_id: int) -> Optional[Tuple[bytes, Dict[str, Any], str]]:
    """解密文件数据，返回 (解密后数据, 文件头信息, 文件类型)"""
    if len(data) < FILE_HEADER_SIZE:
        return None

    header = parse_file_header(data)
    key = get_key(user_id)

    encrypted = bytearray(data[FILE_HEADER_SIZE:FILE_HEADER_SIZE + header["data_length"]])
    actual_checksum = encrypt_decrypt(key, encrypted)
    decrypted = bytes(encrypted)

    header["actual_checksum"] = actual_checksum
    header["match"] = (actual_checksum == header["checksum"])

    if not header["match"]:
        return None

    return decrypted, header, DSPFileType.PROPERTY


def parse_property_inner(decrypted: bytes, verbose: bool = False) -> Dict[str, Any]:
    """解析 Property 文件解密后的内部结构"""
    # [hash string] [int32 data_len] [cluster data]
    hash_str, pos = read_binarywriter_string(decrypted, 0)
    inner_len = struct.unpack('<i', decrypted[pos:pos + 4])[0]
    pos += 4
    cluster_data = decrypted[pos:pos + inner_len]

    result = {
        "type": DSPFileType.PROPERTY,
        "hash": hash_str,
        "inner_length": inner_len,
    }

    # 解析 cluster data
    reader = io.BytesIO(cluster_data)
    result["cluster_version"] = struct.unpack('<i', reader.read(4))[0]
    result["platform"] = struct.unpack('<i', reader.read(4))[0]
    result["platform_name"] = PLATFORM_NAMES.get(result["platform"], f"Unknown({result['platform']})")
    result["user_id"] = struct.unpack('<Q', reader.read(8))[0]
    cluster_count = struct.unpack('<i', reader.read(4))[0]
    result["cluster_count"] = cluster_count

    clusters = []
    for _ in range(cluster_count):
        _pad = struct.unpack('<i', reader.read(4))[0]
        seed = struct.unpack('<q', reader.read(8))[0]

        prod_count = struct.unpack('<i', reader.read(4))[0]
        productions = {}
        for _ in range(prod_count):
            item_id = struct.unpack('<i', reader.read(4))[0]
            count = struct.unpack('<i', reader.read(4))[0]
            productions[item_id] = count

        cons_count = struct.unpack('<i', reader.read(4))[0]
        consumptions = {}
        for _ in range(cons_count):
            item_id = struct.unpack('<i', reader.read(4))[0]
            count = struct.unpack('<i', reader.read(4))[0]
            consumptions[item_id] = count

        clusters.append({
            "seed_key": seed,
            "productions": productions,
            "consumptions": consumptions,
        })

    result["clusters"] = clusters

    # 计算总计
    total_prod: Dict[int, int] = {}
    total_cons: Dict[int, int] = {}
    for c in clusters:
        for item_id, count in c["productions"].items():
            total_prod[item_id] = total_prod.get(item_id, 0) + count
        for item_id, count in c["consumptions"].items():
            total_cons[item_id] = total_cons.get(item_id, 0) + count

    totals = []
    for item_id in MATRIX_IDS:
        totals.append({
            "item_id": item_id,
            "name": MATRIX_NAMES.get(item_id, f"Item {item_id}"),
            "name_short": MATRIX_NAMES.get(item_id, f"Item {item_id}").split(" (")[0] if item_id in MATRIX_NAMES else f"Item {item_id}",
            "production": total_prod.get(item_id, 0),
            "consumption": total_cons.get(item_id, 0),
            "net": total_prod.get(item_id, 0) - total_cons.get(item_id, 0),
        })
    result["totals"] = totals

    return result


# ============================================================
# 数据重建 & 回写
# ============================================================

def modify_cluster(parsed: Dict[str, Any], cluster_idx: int,
                   set_prod: Dict[int, int], set_cons: Dict[int, int]) -> Dict[str, Any]:
    """修改指定集群的生产/消耗值，返回修改后的 parsed 结构"""
    if cluster_idx < 0 or cluster_idx >= len(parsed["clusters"]):
        raise ValueError(f"集群索引 {cluster_idx} 超出范围 (0-{len(parsed['clusters']) - 1})")
    cluster = parsed["clusters"][cluster_idx]
    for item_id, count in set_prod.items():
        cluster["productions"][item_id] = count
    for item_id, count in set_cons.items():
        cluster["consumptions"][item_id] = count
    return parsed


def build_cluster_binary(cluster: Dict[str, Any]) -> bytes:
    """将单个集群数据序列化为二进制 (ClusterPropertyData.Export_Main 格式)"""
    buf = io.BytesIO()
    buf.write(struct.pack('<i', 0))  # padding
    buf.write(struct.pack('<q', cluster["seed_key"]))
    prods = [(k, v) for k, v in cluster["productions"].items() if v != 0]
    conss = [(k, v) for k, v in cluster["consumptions"].items() if v != 0]
    buf.write(struct.pack('<i', len(prods)))
    for item_id, count in prods:
        buf.write(struct.pack('<ii', item_id, count))
    buf.write(struct.pack('<i', len(conss)))
    for item_id, count in conss:
        buf.write(struct.pack('<ii', item_id, count))
    return buf.getvalue()


def build_inner_data(parsed: Dict[str, Any]) -> bytes:
    """重建 Property 内部数据结构 (Export 中 memoryStream 的内容)"""
    buf = io.BytesIO()
    buf.write(struct.pack('<i', parsed["cluster_version"]))
    buf.write(struct.pack('<i', parsed["platform"]))
    buf.write(struct.pack('<Q', parsed["user_id"]))
    buf.write(struct.pack('<i', len(parsed["clusters"])))
    for cluster in parsed["clusters"]:
        buf.write(build_cluster_binary(cluster))
    return buf.getvalue()


def build_encrypted_output(inner_data: bytes, user_id: int) -> bytes:
    """构建完整的加密 Property 文件

    流程对应 PropertySystem.Export:
      1. 计算 MD5F hash
      2. 写入 hash 字符串 + inner_len + inner_data
      3. XOR 加密
      4. 写入文件头: 0, 0, checksum, encrypted_len, encrypted_data
    """
    hash_str = md5f(inner_data)
    # .NET BinaryWriter.Write(string) 格式: 长度前缀(1字节) + UTF-8
    # MD5F 固定输出 32 字符，长度前缀为 1 字节
    assert len(hash_str) == 32

    # 构造 memoryStream2: [hash_str] [inner_len] [inner_data]
    ms2 = io.BytesIO()
    ms2.write(bytes([len(hash_str)]))
    ms2.write(hash_str.encode('utf-8'))
    ms2.write(struct.pack('<i', len(inner_data)))
    ms2.write(inner_data)
    array2 = bytearray(ms2.getvalue())

    # 加密
    key = get_key(user_id)
    checksum = encrypt_decrypt(key, array2)
    encrypted = bytes(array2)

    # 构造最终文件
    output = io.BytesIO()
    output.write(struct.pack('<i', 0))           # SaveToFile.Write(0)
    output.write(struct.pack('<i', 0))           # Export version
    output.write(struct.pack('<I', checksum))     # checksum
    output.write(struct.pack('<i', len(encrypted))) # data length
    output.write(encrypted)

    return output.getvalue()


# ============================================================
# 输出格式化
# ============================================================

def format_property_text(result: Dict[str, Any]) -> str:
    """格式化 Property 结果为可读文本"""
    lines = []
    lines.append(f"  版本 (Version):      {result['cluster_version']}")
    lines.append(f"  平台 (Platform):     {result['platform']} ({result['platform_name']})")
    lines.append(f"  用户ID (UserId):     {result['user_id']}")
    lines.append(f"  集群数 (Clusters):   {result['cluster_count']}")
    lines.append("")

    for i, cluster in enumerate(result["clusters"]):
        seed = cluster["seed_key"]
        prods = cluster["productions"]
        conss = cluster["consumptions"]

        lines.append(f"  集群 {i + 1}: SeedKey = {seed}")
        lines.append(f"    {'矩阵类型':<18} {'生产量':>12} {'消耗量':>12} {'净值':>12}")
        lines.append(f"    {'-' * 18} {'-' * 12} {'-' * 12} {'-' * 12}")
        for item_id in MATRIX_IDS:
            prod = prods.get(item_id, 0)
            cons = conss.get(item_id, 0)
            net = prod - cons
            name = MATRIX_NAMES.get(item_id, f"Item {item_id}")
            lines.append(f"    {name:<18} {prod:>12} {cons:>12} {net:>12}")
        lines.append("")

    if result["cluster_count"] > 1:
        lines.append(f"  === 总计 (所有集群) ===")
        lines.append(f"  {'矩阵类型':<18} {'总生产量':>12} {'总消耗量':>12} {'总净值':>12}")
        lines.append(f"  {'-' * 18} {'-' * 12} {'-' * 12} {'-' * 12}")
        for t in result["totals"]:
            lines.append(f"  {t['name']:<18} {t['production']:>12} {t['consumption']:>12} {t['net']:>12}")

    return "\n".join(lines)


def format_property_json(result: Dict[str, Any]) -> str:
    """格式化 Property 结果为 JSON"""
    # 转换 int keys 为 string (JSON 要求)
    out = {
        "type": result["type"],
        "hash": result["hash"],
        "version": result["cluster_version"],
        "platform": result["platform"],
        "platform_name": result["platform_name"],
        "user_id": result["user_id"],
        "cluster_count": result["cluster_count"],
        "clusters": [],
        "totals": result["totals"],
    }
    for cluster in result["clusters"]:
        out["clusters"].append({
            "seed_key": cluster["seed_key"],
            "productions": {str(k): v for k, v in cluster["productions"].items()},
            "consumptions": {str(k): v for k, v in cluster["consumptions"].items()},
        })
    return json.dumps(out, ensure_ascii=False, indent=2)


# ============================================================
# 主处理逻辑
# ============================================================

def process_single_file(
    filepath: str,
    user_id: Optional[int] = None,
    output_json: bool = False,
    raw_only: bool = False,
    verbose: bool = False,
    set_prod: Optional[Dict[int, int]] = None,
    set_cons: Optional[Dict[int, int]] = None,
    cluster_idx: int = 0,
    output_path: Optional[str] = None,
) -> bool:
    """处理单个文件，返回是否成功"""
    if not os.path.isfile(filepath):
        print(f"[SKIP] 不是文件: {filepath}")
        return False

    if user_id is None:
        user_id = extract_user_id(filepath)
        if user_id is None:
            print(f"[FAIL] 无法从文件名提取 User ID: {filepath}")
            print(f"       请使用 --user-id 参数指定")
            return False

    file_type = detect_file_type(filepath)

    with open(filepath, 'rb') as f:
        data = f.read()

    # ================================================================
    # 第一步: 基本信息
    # ================================================================
    print("=" * 60)
    print(f"  文件: {filepath}")
    print(f"  大小: {len(data)} bytes (0x{len(data):X})")
    print(f"  类型: {file_type}")

    # ================================================================
    # 第二步: 密钥计算
    # ================================================================
    low16 = user_id & 0xFFFF
    high16 = (user_id >> 32) & 0xFFFF
    key = get_key(user_id)

    print("-" * 60)
    print("  [密钥计算]")
    print(f"    Steam User ID        = {user_id}")
    print(f"    User ID (hex)        = 0x{user_id:016X}")
    print(f"    User ID & 0xFFFF     = 0x{low16:04X} ({low16})")
    print(f"    (User ID >> 32) & 0xFFFF = 0x{high16:04X} ({high16})")
    print(f"    XOR 运算: 0x{low16:04X} ^ 0x{high16:04X}")
    print(f"    => 密钥 (Key)        = 0x{key:08X} ({key})")

    # ================================================================
    # 第三步: 文件头解析
    # ================================================================
    header = parse_file_header(data)
    print("-" * 60)
    print("  [文件头]")
    print(f"    [0x00] Header Zero:  0x{header['header_zero']:08X} ({header['header_zero']})")
    print(f"    [0x04] Version:      0x{header['version']:08X} ({header['version']})")
    print(f"    [0x08] Checksum:     0x{header['checksum']:08X} (存储于文件)")
    print(f"    [0x0C] Data Length:  {header['data_length']} bytes (0x{header['data_length']:X})")

    # ================================================================
    # 第四步: 解密
    # ================================================================
    print("-" * 60)
    print("  [解密过程]")
    print(f"    加密数据偏移:  0x{FILE_HEADER_SIZE:02X}")
    print(f"    加密数据大小:  {header['data_length']} bytes")
    print(f"    PRNG 算法:     NGPT.Random (Park-Miller LCG, a=48271, m=2147483647)")
    print(f"    加密方式:      XOR 流密码 (对称加密/解密)")

    result = decrypt_file(data, user_id)
    if result is None:
        print(f"    解密结果:      [失败] 校验码不匹配")
        print(f"    文件校验码:    0x{header['checksum']:08X}")
        print(f"    计算校验码:    通过密钥 0x{key:08X} 解密后的校验码不匹配")
        print("=" * 60)
        return False

    decrypted, header, ftype = result

    print(f"    文件校验码:    0x{header['checksum']:08X} (存储于文件)")
    print(f"    计算校验码:    0x{header['actual_checksum']:08X} (解密后计算)")
    print(f"    校验结果:      [OK] 校验码匹配，解密成功!")

    # ================================================================
    # 第五步: 解密后结构
    # ================================================================
    if not raw_only:
        print("-" * 60)
        print("  [解密后结构]")
        hash_str, pos = read_binarywriter_string(decrypted, 0)
        inner_len = struct.unpack('<i', decrypted[pos:pos + 4])[0]
        print(f"    MD5F Hash:      {hash_str}")
        print(f"    Inner Length:   {inner_len} bytes")

    if raw_only:
        outpath = filepath + ".decrypted.bin"
        with open(outpath, 'wb') as f:
            f.write(decrypted)
        print(f"    输出文件:       {outpath} ({len(decrypted)} bytes)")
        print("=" * 60)
        return True

    # ================================================================
    # 第六步: 解析元数据
    # ================================================================
    try:
        parsed = parse_property_inner(decrypted)
    except Exception as e:
        print(f"    解析错误: {e}")
        if verbose:
            import traceback
            traceback.print_exc()
        print("=" * 60)
        return False

    if output_json:
        output = format_property_json(parsed)
    else:
        output = format_property_text(parsed)

    print(output)

    # ================================================================
    # 第七步: 修改 & 回写 (可选)
    # ================================================================
    has_modifications = (set_prod is not None and len(set_prod) > 0) or \
                        (set_cons is not None and len(set_cons) > 0)

    if has_modifications:
        print("-" * 60)
        print("  [修改操作]")
        parsed = modify_cluster(parsed, cluster_idx, set_prod or {}, set_cons or {})

        if set_prod:
            for item_id, count in set_prod.items():
                name = MATRIX_NAMES.get(item_id, f"Item {item_id}")
                print(f"    设置生产: {name} = {count}")
        if set_cons:
            for item_id, count in set_cons.items():
                name = MATRIX_NAMES.get(item_id, f"Item {item_id}")
                print(f"    设置消耗: {name} = {count}")

        # 重建并加密
        inner_data = build_inner_data(parsed)
        new_hash = md5f(inner_data)
        encrypted_output = build_encrypted_output(inner_data, user_id)

        print(f"    新 MD5F Hash:  {new_hash}")
        print(f"    输出大小:      {len(encrypted_output)} bytes")

        # 确定输出路径
        if output_path:
            out = output_path
        else:
            base, ext = os.path.splitext(filepath)
            out = f"{base}.modified{ext}"

        with open(out, 'wb') as f:
            f.write(encrypted_output)
        print(f"    输出文件:      {out}")
        print(f"    [OK] 修改完成! 备份原文件后替换即可生效。")

    print("=" * 60)
    return True


def process_directory(
    dirpath: str,
    user_id: Optional[int] = None,
    output_json: bool = False,
    raw_only: bool = False,
    verbose: bool = False,
    pattern: str = "*",
) -> Tuple[int, int]:
    """批量处理目录下的文件"""
    success = 0
    failed = 0

    # 匹配看起来像 SteamID64 的文件 (17位数字) 或所有文件
    if pattern == "*":
        entries = os.listdir(dirpath)
        has_digit_files = any(f.isdigit() and len(f) >= 15 for f in entries)
        candidates = []
        for f in entries:
            full = os.path.join(dirpath, f)
            if not os.path.isfile(full):
                continue
            if f.isdigit() and len(f) >= 15:
                candidates.append(full)
            elif not has_digit_files:
                candidates.append(full)
    else:
        candidates = glob_module.glob(os.path.join(dirpath, pattern))

    for filepath in sorted(candidates):
        if process_single_file(filepath, user_id, output_json, raw_only, verbose):
            success += 1
        else:
            failed += 1

    return success, failed


# ============================================================
# CLI
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="戴森球计划 (Dyson Sphere Program) 存档解密/修改工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s Property/文件名                              # 解密查看
  %(prog)s Property/文件名 --set-prod 6001=99999        # 修改单个值
  %(prog)s Property/文件名 --set-prod 6001=99,6002=88   # 逗号分隔批量修改
  %(prog)s Property/名前 -o out.bin                     # 指定输出文件
  %(prog)s Property/                                    # 批量解密目录
  %(prog)s --user-id <SteamID64> renamed.bin              # 手动指定 Steam ID
  %(prog)s --json Property/文件名                       # JSON 格式输出

矩阵 Item ID:
  6001=电磁矩阵  6002=能量矩阵  6003=结构矩阵
  6004=信息矩阵  6005=引力矩阵  6006=宇宙矩阵
        """,
    )
    parser.add_argument(
        "path",
        help="文件或目录路径",
    )
    parser.add_argument(
        "--user-id", "-u", type=int, default=None,
        help="手动指定 Steam User ID64 (默认从文件名提取)",
    )
    parser.add_argument(
        "--json", "-j", action="store_true",
        help="以 JSON 格式输出 (默认文本表格)",
    )
    parser.add_argument(
        "--raw", "-r", action="store_true",
        help="仅解密，不解析内部结构 (输出 .decrypted.bin)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="显示详细调试信息",
    )
    parser.add_argument(
        "--pattern", "-p", default="*",
        help="批量处理时的文件匹配模式 (默认匹配所有数字文件名)",
    )
    parser.add_argument(
        "--set-prod", dest="set_prod", action="append", default=None,
        metavar="ID=VAL[,ID=VAL...]",
        help="设置生产量，逗号分隔多个值 (可多次使用)",
    )
    parser.add_argument(
        "--set-cons", dest="set_cons", action="append", default=None,
        metavar="ID=VAL[,ID=VAL...]",
        help="设置消耗量，逗号分隔多个值 (可多次使用)",
    )
    parser.add_argument(
        "--cluster", "-c", type=int, default=0,
        help="修改操作的目标集群索引 (默认: 0 即第一个集群)",
    )
    parser.add_argument(
        "--output", "-o", type=str, default=None,
        help="修改后的输出文件路径 (默认: 原文件名.modified)",
    )

    args = parser.parse_args()

    # 解析 --set-prod / --set-cons 参数 (支持 "ID=VAL" 和 "ID=VAL,ID=VAL" 格式)
    def parse_kv(items):
        if items is None:
            return None
        result = {}
        for item in items:
            for part in item.split(","):
                part = part.strip()
                if not part:
                    continue
                kv = part.split("=", 1)
                if len(kv) != 2:
                    print(f"错误: 参数格式无效 '{part}'，应为 ITEM_ID=COUNT")
                    sys.exit(1)
                try:
                    result[int(kv[0])] = int(kv[1])
                except ValueError:
                    print(f"错误: 无法解析数值 '{part}'")
                    sys.exit(1)
        return result if result else None

    set_prod = parse_kv(args.set_prod)
    set_cons = parse_kv(args.set_cons)

    if not os.path.exists(args.path):
        print(f"错误: 路径不存在: {args.path}")
        sys.exit(1)

    if os.path.isdir(args.path):
        if set_prod or set_cons:
            print("错误: 修改操作不支持批量处理目录")
            sys.exit(1)
        success, failed = process_directory(
            args.path, args.user_id, args.json, args.raw, args.verbose, args.pattern
        )
        print(f"\n处理完成: 成功 {success}, 失败 {failed}")
    else:
        ok = process_single_file(
            args.path, args.user_id, args.json, args.raw, args.verbose,
            set_prod, set_cons, args.cluster, args.output,
        )
        if not ok:
            sys.exit(1)


if __name__ == '__main__':
    main()
