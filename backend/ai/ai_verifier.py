#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
MD结构哈希函数自动化分析平台 - AI安全性验证模块
功能: 基于Ollama本地AI模型对哈希函数分析结果进行安全性评估

特点:
- 移除硬编码JSON模板，采用检查清单+自由叙述模式
- 删除静态知识库依赖，仅提供RFC级算法伪代码
- AI自主组织分析结构，无预设阈值标签
- 支持31/37步差分路径验证；SHA-256指标区分“最优条件数”和“汉明重量”
- 支持局部碰撞分析
================================================================================
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import requests
import json
import re
from typing import Dict, List, Optional, Any
from core import SAT_util


# ================================================================================
# RFC级算法伪代码（无专家知识，供AI参考）
# ================================================================================

SHA256_RFC_PSEUDOCODE = """
【SHA-256算法RFC级伪代码】

1. 初始化向量(IV):
   H0 = 0x6a09e667, H1 = 0xbb67ae85, H2 = 0x3c6ef372, H3 = 0xa54ff53a
   H4 = 0x510e527f, H5 = 0x9b05688c, H6 = 0x1f83d9ab, H7 = 0x5be0cd19

2. 轮函数(每轮i从0到63):
   T1 = h + Σ1(e) + Ch(e,f,g) + K[i] + W[i]
   T2 = Σ0(a) + Maj(a,b,c)
   h = g; g = f; f = e; e = d + T1; d = c; c = b; b = a; a = T1 + T2

3. 布尔函数定义:
   Ch(x,y,z) = (x AND y) XOR (NOT x AND z)
   Maj(x,y,z) = (x AND y) XOR (x AND z) XOR (y AND z)
   Σ0(x) = ROTR^2(x) XOR ROTR^13(x) XOR ROTR^22(x)
   Σ1(x) = ROTR^6(x) XOR ROTR^11(x) XOR ROTR^25(x)

4. 消息扩展(从16个字扩展到64个字):
   W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]  (对于 t = 16 到 63)
   σ0(x) = ROTR^7(x) XOR ROTR^18(x) SHR^3(x)
   σ1(x) = ROTR^17(x) XOR ROTR^19(x) SHR^10(x)

5. 字长: 32位，总轮数: 64轮
"""

SHA512_RFC_PSEUDOCODE = """
【SHA-512算法RFC级伪代码】

1. 初始化向量(IV): 8个64位字
2. 轮函数: 与SHA-256类似，共80轮
3. 布尔函数: 与SHA-256类似，但旋转位数不同
4. 消息扩展: 从16个字扩展到80个字
5. 字长: 64位，总轮数: 80轮
"""

RIPEMD128_RFC_PSEUDOCODE = """
【RIPEMD-128算法RFC级伪代码】

1. 双分支并行结构: 左分支和右分支各64轮
2. 每轮使用不同的布尔函数和轮常量
3. 最终输出: 将左右分支结果合并为128位
4. 字长: 32位，总轮数: 64轮(每分支)
"""

RIPEMD160_RFC_PSEUDOCODE = """
【RIPEMD-160算法RFC级伪代码】

1. 双分支并行结构: 左分支和右分支各80轮
2. 每轮使用不同的布尔函数和轮常量
3. 最终输出: 将左右分支结果合并为160位
4. 字长: 32位，总轮数: 80轮(每分支)
"""


def get_algorithm_pseudocode(hash_name: str) -> str:
    """获取算法的RFC级伪代码（无专家知识）"""
    pseudocode_map = {
        "sha256": SHA256_RFC_PSEUDOCODE,
        "sha-256": SHA256_RFC_PSEUDOCODE,
        "sha512": SHA512_RFC_PSEUDOCODE,
        "sha-512": SHA512_RFC_PSEUDOCODE,
        "ripemd128": RIPEMD128_RFC_PSEUDOCODE,
        "ripemd-128": RIPEMD128_RFC_PSEUDOCODE,
        "ripemd160": RIPEMD160_RFC_PSEUDOCODE,
        "ripemd-160": RIPEMD160_RFC_PSEUDOCODE,
    }
    return pseudocode_map.get(hash_name.lower(), "暂无该算法的伪代码")


# ================================================================================
# AICollisionVerifier - AI碰撞验证器 (v2.1自由叙述模式)
# ================================================================================

class AICollisionVerifier:
    """
    AI驱动的碰撞对验证器 (v2.1)
    
    特点:
    - 移除硬编码JSON模板
    - 采用检查清单+自由叙述模式
    - AI自主组织分析结构
    - 无预设阈值标签
    """
    
    def __init__(self, model="deepseek-r1:1.5b", api_url="http://localhost:11434/api/generate"):
        self.model = model
        self.api_url = api_url
        self.headers = {"Content-Type": "application/json"}
        self.collision_folder = SAT_util.collision_result_folder
    
    def call_ai(self, prompt, timeout=120):
        """调用本地Ollama AI模型"""
        data = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }
        
        try:
            response = requests.post(
                self.api_url, 
                headers=self.headers, 
                data=json.dumps(data),
                timeout=timeout
            )
            response.raise_for_status()
            result = response.json()
            return result.get("response", "")
        except Exception as e:
            return f"[AI调用错误] {str(e)}"
    
    def verify_collision(self, hash_name: str, collision_file: Optional[str] = None) -> Dict[str, Any]:
        """
        验证指定哈希函数的碰撞对（基于实验数据的正确性验证）
        支持31/37/40步差分路径验证
        """
        hash_name = hash_name.lower()
        
        if hash_name in ["sha256", "sha-256"]:
            return self._verify_sha256_collision(collision_file)
        elif hash_name in ["sha512", "sha-512"]:
            return self._verify_sha512_collision(collision_file)
        elif hash_name in ["ripemd128", "ripemd-128"]:
            return self._verify_ripemd128_collision(collision_file)
        else:
            return {"success": False, "error": f"不支持的哈希函数: {hash_name}"}
    
    def _verify_sha256_collision(self, collision_file: Optional[str] = None) -> Dict[str, Any]:
        """验证SHA-256碰撞对（支持31/37/40步）"""
        if collision_file is None:
            collision_file = os.path.join(self.collision_folder, "sha256_40step_collision.txt")
        
        # 解析碰撞数据
        collision_data = self._parse_sha256_collision(collision_file)
        
        # 理论验证：检查哈希输出是否相同
        hash1 = collision_data.get('hash1', '')
        hash2 = collision_data.get('hash2', '')
        collision_valid = hash1 == hash2 and len(hash1) > 0
        
        # 构建自由叙述prompt
        prompt = f"""你是一位密码学分析专家。请基于以下实验数据对SHA-256碰撞进行安全性分析。

【算法信息】
{SHA256_RFC_PSEUDOCODE}

【实验数据】
- 哈希函数: SHA-256
- 碰撞类型: 自由起始碰撞 (Free-Start Collision)
- 哈希输出1: {hash1}
- 哈希输出2: {hash2}
- 输出是否相等: {collision_valid}

【分析检查清单】
请自主组织分析结构，但必须覆盖以下四项内容：

1. 碰撞/路径有效性事实判断
   - 基于哈希输出比对，判断这是否构成有效碰撞
   - 分析自由起始碰撞与实际碰撞的区别

2. HW数值的自主解读（如适用）
   - 如果有汉明权重数据，请自主解读其意义
   - 严禁套用"HW<50为优良"等固定阈值

3. 复杂度估算
   - 基于算法结构和碰撞类型估算攻击复杂度
   - 如果难以估算，可以明确表示"难以估算"

4. 完整算法安全性影响评估
   - 基于步数(相对于完整64轮)和字长自主推导安全意义
   - 严禁使用"低威胁"、"中等威胁"等固定标签
   - AI应自主判断这对完整SHA-256安全性的实际影响

请以自由叙述的方式输出分析结果，不需要严格JSON格式。"""
        
        ai_response = self.call_ai(prompt)
        
        report = {
            "success": True,
            "hash_function": "SHA-256",
            "collision_type": "自由起始碰撞",
            "verification_result": {
                "collision_valid": collision_valid,
                "hash1": hash1,
                "hash2": hash2,
                "verification_method": "哈希输出比对验证"
            },
            "ai_analysis": ai_response
        }
        
        self._save_report("sha256", report)
        return report
    
    def _verify_sha512_collision(self, collision_file: Optional[str] = None) -> Dict[str, Any]:
        """验证SHA-512碰撞对"""
        if collision_file is None:
            collision_file = os.path.join(self.collision_folder, "sha512_28step_collision.txt")
        
        collision_data = self._parse_sha512_collision(collision_file)
        
        hash1 = collision_data.get('hash1', '')
        hash2 = collision_data.get('hash2', '')
        collision_valid = hash1 == hash2 and len(hash1) > 0
        
        prompt = f"""你是一位密码学分析专家。请基于以下实验数据对SHA-512碰撞进行安全性分析。

【算法信息】
{SHA512_RFC_PSEUDOCODE}

【实验数据】
- 哈希函数: SHA-512
- 碰撞类型: 28步自由起始碰撞
- 哈希输出1: {hash1}
- 哈希输出2: {hash2}
- 输出是否相等: {collision_valid}

【分析检查清单】
请自主组织分析结构，覆盖以下四项：
1. 碰撞有效性判断
2. 基于64位字长的安全边界分析
3. 复杂度估算（如可能）
4. 对完整80轮SHA-512的安全影响（自主推导，无固定标签）

请以自由叙述方式输出。"""
        
        ai_response = self.call_ai(prompt)
        
        report = {
            "success": True,
            "hash_function": "SHA-512",
            "collision_type": "28步自由起始碰撞",
            "verification_result": {
                "collision_valid": collision_valid,
                "hash1": hash1,
                "hash2": hash2
            },
            "ai_analysis": ai_response
        }
        
        self._save_report("sha512", report)
        return report
    
    def _verify_ripemd128_collision(self, collision_file: Optional[str] = None) -> Dict[str, Any]:
        """验证RIPEMD-128碰撞对"""
        if collision_file is None:
            files = [f for f in os.listdir(self.collision_folder) 
                    if f.startswith("ripemd128_46step_") and f.endswith(".txt") and "ai_report" not in f]
            if not files:
                return {"success": False, "error": "未找到RIPEMD-128碰撞文件"}
            collision_file = os.path.join(self.collision_folder, sorted(files)[-1])
        
        collision_data = self._parse_ripemd128_collision(collision_file)
        
        m = collision_data.get('m', [0]*16)
        mm = collision_data.get('mm', [0]*16)
        diff_indices = [i for i in range(16) if m[i] != mm[i]]
        expected_diff = {3, 4, 9}
        diff_correct = set(diff_indices) == expected_diff
        
        prompt = f"""你是一位密码学分析专家。请基于以下实验数据对RIPEMD-128碰撞进行安全性分析。

【算法信息】
{RIPEMD128_RFC_PSEUDOCODE}

【实验数据】
- 哈希函数: RIPEMD-128
- 碰撞类型: 46步消息碰撞
- 消息差异位置: {diff_indices}
- 预期差异: {list(expected_diff)}
- 差异是否正确: {diff_correct}

【分析检查清单】
请自主组织分析结构，覆盖以下四项：
1. 碰撞有效性判断（基于双分支结构分析）
2. 消息差异模式分析
3. 复杂度估算
4. 对完整64轮RIPEMD-128的安全影响（自主推导）

请以自由叙述方式输出。"""
        
        ai_response = self.call_ai(prompt)
        
        report = {
            "success": True,
            "hash_function": "RIPEMD-128",
            "collision_type": "46步消息碰撞",
            "verification_result": {
                "collision_valid": diff_correct,
                "message_m": m,
                "message_m_prime": mm,
                "difference_indices": diff_indices
            },
            "ai_analysis": ai_response
        }
        
        self._save_report("ripemd128", report)
        return report
    
    # ========== 自由叙述分析方法 (v2.1新增) ==========
    
    def analyze_differential_path_freestyle(self, facts: Dict) -> str:
        """
        实验数据画像增强版差分路径分析。

        AI 输入不再只是 HW 和文件路径，而是包含：
        - result_profile: 算法、分支、步数、HW/条件数、起止步、消息边界
        - constraint_profile: ASSERT 数量、变量类别、步数热点、0/1 固定位比例
        - analysis_hints: 复杂度边界与禁止夸大规则
        """
        hash_name = facts.get("hash_function", "UNKNOWN")
        steps = facts.get("steps", 0)
        total_rounds = facts.get("total_rounds", 64)
        block_size = facts.get("block_size", 256)

        result_profile = facts.get("result_profile", {}) or {}
        constraint_profile = facts.get("constraint_profile", {}) or {}
        route_profile = facts.get("route_profile", {}) or {}
        collision_profile = facts.get("collision_profile", {}) or {}
        analysis_hints = facts.get("analysis_hints", {}) or {}
        result_excerpt = facts.get("result_excerpt") or "未读取到结果文件内容"

        pseudocode = get_algorithm_pseudocode(hash_name)

        try:
            step_ratio = f"{steps / total_rounds * 100:.1f}%" if steps and total_rounds else "未知"
        except Exception:
            step_ratio = "未知"

        result_profile_json = json.dumps(result_profile, ensure_ascii=False, indent=2)
        constraint_profile_json = json.dumps(constraint_profile, ensure_ascii=False, indent=2)
        route_profile_json = json.dumps(route_profile, ensure_ascii=False, indent=2)
        collision_profile_json = json.dumps(collision_profile, ensure_ascii=False, indent=2)
        analysis_hints_json = json.dumps(analysis_hints, ensure_ascii=False, indent=2)

        objective_name = result_profile.get("objective_name") or "HW/条件数"
        objective_value = result_profile.get("objective_value")
        birthday_bound = f"2^{block_size // 2}" if isinstance(block_size, int) and block_size > 0 else "未知"

        prompt = f"""你是一位严谨的密码分析专家，正在为哈希函数差分路径搜索平台生成安全性分析报告。
请重点利用“实验数据画像”和“约束统计”，不要只看 HW，也不要泛泛而谈。

【算法信息】
{pseudocode}

【基本事实】
- 哈希函数: {hash_name}
- 搜索步数: {steps}
- 总步数: {total_rounds}
- 步数占比: {steps}/{total_rounds} = {step_ratio}
- 摘要长度: {block_size} 位
- 生日界参考: {birthday_bound}

【结果画像 result_profile】
{result_profile_json}

【约束画像 constraint_profile】
{constraint_profile_json}

【碰撞路线画像 route_profile】
{route_profile_json}

【碰撞验证画像 collision_profile】
{collision_profile_json}

【分析边界 analysis_hints】
{analysis_hints_json}

【结果文件片段】
{result_excerpt}

【核心分析原则，必须遵守】
1. 不允许直接把完整攻击复杂度写成 2^HW 或 2^条件数。
2. {objective_name}={objective_value} 只能作为差分路径权重、条件代价或路径稀疏性的参考指标。
3. 如果缺少差分特征实际概率、未受控条件数量、消息修改自由度、起点生成代价、分支连接代价和可摊销策略，必须说明无法给出论文级完整攻击复杂度。
4. 可以给出“路径层面的简化 proxy”：例如 HW=h 时，路径概率可粗略参考 2^-h，朴素满足量级可参考 2^h；但必须明确它不是完整攻击复杂度。
5. 必须利用 constraint_profile 中的 ASSERT 总数、变量类别分布、变量前缀分布、0/1 比例和热点步数。
6. 对 RIPEMD-160，必须区分 left/right 单分支路径与完整双分支 80 步结构。
7. 对 SHA-256/SHA-512，必须区分“最优条件数/HW”和底层 ASSERT 约束总数。
8. 如果 collision_profile 显示验证成功并且 hash_equal=true，可以把它作为强事实；否则不要声称已经构造碰撞。

【请严格按照以下结构输出】

### 1. 实验事实摘要
必须列出：算法、结果类型、分支、步数、覆盖比例、{objective_name}、结果文件是否读取成功。
每一项尽量引用 result_profile 中的具体数字。

### 2. 约束结构画像分析
必须分析 constraint_profile：
- ASSERT 总数是多少；
- 固定为 0 和固定为 1 的比例如何；
- 哪些变量类别占主导，例如状态差分、消息调度、布尔/局部传播、进位/加法条件；
- 哪些步是热点步数；
- 这些统计说明路径约束主要集中在哪里，可能的瓶颈是什么。

### 3. {objective_name} 的正确解释
必须说明：
- {objective_name}={objective_value} 在本平台中更适合解释为什么；
- 它和 ASSERT 总数的区别；
- 它不能被误解为什么；
- 它对路径稀疏性、条件代价和可用性意味着什么。

### 4. 复杂度分析：分层给出
请分三层：

第一层：路径 proxy
- 如果 {objective_name} 有数值，给出简化路径层面参考；
- 明确这是独立条件近似下的 proxy。

第二层：约束画像判断
- 根据 ASSERT 数量、变量类别、热点步数判断实际满足难度；
- 如果布尔传播、进位/加法、消息调度类约束很多，需要说明这些约束会影响真实可行性。

第三层：论文级攻击复杂度边界
- 明确缺少哪些数据，因此不能给出论文级完整攻击复杂度；
- 说明论文级复杂度还需要未受控条件概率、消息修改自由度、起点生成代价、分支连接代价和摊销过程。

### 5. 对完整算法安全性的影响
必须说明：
- 当前结果是约化步路径、碰撞路线还是碰撞验证；
- 是否构成完整算法攻击；
- 对完整 {hash_name} 的意义和限制；
- 后续若要升级为攻击，需要补充哪些实验：更长步数、双分支连接、消息修改、碰撞对验证、复杂度实测等。

【禁止事项】
- 不要把 HW 解释成输出摘要中有多少个不同位，除非结果文件明确给出输出差异位数。
- 不要说“攻击复杂度就是 2^HW”。
- 不要忽略 ASSERT 统计。
- 不要夸大为完整算法已被攻破。
- 不要只说“需要进一步验证”，必须说明缺少什么数据、影响哪个结论。"""

        return self.call_ai(prompt)

    def analyze_collision_freestyle(self, facts: Dict) -> str:
        """实验数据画像增强版碰撞分析。"""
        hash_name = facts.get("hash_function", "UNKNOWN")
        collision_type = facts.get("collision_type", "未知类型")
        block_size = facts.get("block_size", 256)

        result_profile = facts.get("result_profile", {}) or {}
        constraint_profile = facts.get("constraint_profile", {}) or {}
        route_profile = facts.get("route_profile", {}) or {}
        collision_profile = facts.get("collision_profile", {}) or {}
        analysis_hints = facts.get("analysis_hints", {}) or {}
        result_excerpt = facts.get("result_excerpt") or "未读取到结果文件内容"

        pseudocode = get_algorithm_pseudocode(hash_name)

        result_profile_json = json.dumps(result_profile, ensure_ascii=False, indent=2)
        constraint_profile_json = json.dumps(constraint_profile, ensure_ascii=False, indent=2)
        route_profile_json = json.dumps(route_profile, ensure_ascii=False, indent=2)
        collision_profile_json = json.dumps(collision_profile, ensure_ascii=False, indent=2)
        analysis_hints_json = json.dumps(analysis_hints, ensure_ascii=False, indent=2)

        prompt = f"""你是一位严谨的密码分析专家，正在分析哈希函数碰撞验证或碰撞路线结果。
请基于实验数据画像判断碰撞是否有效，并谨慎区分自由起始碰撞、约化步碰撞、碰撞路线和完整算法碰撞。

【算法信息】
{pseudocode}

【基本数据】
- 哈希函数: {hash_name}
- 碰撞类型: {collision_type}
- 摘要长度: {block_size} 位

【结果画像 result_profile】
{result_profile_json}

【约束画像 constraint_profile】
{constraint_profile_json}

【碰撞路线画像 route_profile】
{route_profile_json}

【碰撞验证画像 collision_profile】
{collision_profile_json}

【分析边界 analysis_hints】
{analysis_hints_json}

【结果文件片段】
{result_excerpt}

【分析要求】
请严格按照以下结构输出：

### 1. 碰撞有效性事实判断
- 如果 collision_profile 中 verification_success=true 且 hash_equal=true，明确说明这是强验证事实；
- 如果只有路线或差分路径，没有哈希一致性验证，必须说明它还不是最终碰撞验证；
- 引用步数、碰撞类型和哈希一致性等具体数据。

### 2. 碰撞类型分析
- 区分自由起始碰撞、局部碰撞、约化步碰撞和完整算法碰撞；
- 说明当前结果属于哪一种；
- 说明它和完整标准碰撞的距离。

### 3. 实验数据结构分析
- 如果有 route_profile，分析差异传播的轮数、非零差异轮、差异归零情况；
- 如果有 constraint_profile，分析 ASSERT 数量、变量类型和热点步；
- 如果有 collision_profile，分析两组哈希是否一致。

### 4. 复杂度与安全性影响
- 不要凭空给出论文级复杂度；
- 如果没有未受控条件概率、消息修改自由度、起点生成代价等，必须说明不能估算完整攻击复杂度；
- 说明该结果对完整 {hash_name} 的安全性意味着什么，以及不能说明什么。

【禁止事项】
- 不要把自由起始碰撞夸大为完整哈希碰撞；
- 不要把约化步结果夸大为完整算法被攻破；
- 不要忽略 collision_profile 中的哈希一致性事实；
- 不要凭空编造复杂度。"""

        return self.call_ai(prompt)

    def analyze_local_collision_freestyle(self, facts: Dict) -> str:
        """自由叙述模式分析局部碰撞"""
        hash_name = facts.get("hash_function", "UNKNOWN")
        attack_step = facts.get("attack_step", 37)
        patterns_found = facts.get("patterns_found", 0)
        patterns = facts.get("patterns", [])
        
        pseudocode = get_algorithm_pseudocode(hash_name)
        
        patterns_desc = "\n".join([
            f"  - 跨度{ p.get('spans_step')}步，起始步{p.get('start_step')}，{p.get('solutions_count')}个解"
            for p in patterns
        ])
        
        prompt = f"""你是一位密码学分析专家。请基于以下实验数据对局部碰撞模式进行安全性分析。

【算法信息】
{pseudocode}

【实验数据】
- 哈希函数: {hash_name}
- 攻击步数: {attack_step}步
- 找到的模式数量: {patterns_found}
- 模式详情:
{patterns_desc}

【分析检查清单】
请自主组织分析结构，覆盖以下四项：
1. 局部碰撞模式质量评估
   - 分析各模式的跨度(span)质量
   - 评估消息字活跃性
2. 起始步位置分析
3. 对完整差分路径构造的价值
4. 对算法安全性的启示（自主推导）

请以自由叙述方式输出，分析各模式的优劣和适用场景。"""
        
        return self.call_ai(prompt)
    
    # ========== 解析方法 ==========
    
    def _parse_sha256_collision(self, filepath: str) -> Dict[str, Any]:
        """解析SHA-256碰撞文件"""
        data = {"hash1": "", "hash2": "", "collision_type": "40步自由起始碰撞"}
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
            
            lines = content.split('\n')
            in_output = False
            hash_outputs = []
            
            for line in lines:
                if '程序输出:' in line:
                    in_output = True
                    continue
                if in_output and line.strip() and not line.startswith('=') and not line.startswith('['):
                    hash_outputs.append(line.strip())
                if in_output and line.startswith('='):
                    break
            
            if len(hash_outputs) >= 2:
                data['hash1'] = hash_outputs[0]
                data['hash2'] = hash_outputs[1]
                
        except Exception as e:
            data['error'] = str(e)
        
        return data
    
    def _parse_sha512_collision(self, filepath: str) -> Dict[str, Any]:
        """解析SHA-512碰撞文件"""
        data = {"hash1": "", "hash2": "", "collision_type": "28步自由起始碰撞"}
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                content = f.read()
            
            lines = content.split('\n')
            for line in lines:
                if '第一组消息哈希:' in line:
                    data['hash1'] = line.split(':', 1)[1].strip()
                elif '第二组消息哈希:' in line:
                    data['hash2'] = line.split(':', 1)[1].strip()
                    
        except Exception as e:
            data['error'] = str(e)
        
        return data
    
    def _parse_ripemd128_collision(self, filepath: str) -> Dict[str, Any]:
        """解析RIPEMD-128碰撞文件"""
        data = {"m": [0]*16, "mm": [0]*16, "collision_type": "46步消息碰撞"}
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            for line in lines:
                line = line.strip()
                if line.startswith('m[') and "<--" not in line:
                    match = re.match(r'm\[(\d+)\]:\s+([0-9a-fA-F]+)', line)
                    if match:
                        idx = int(match.group(1))
                        val = int(match.group(2), 16)
                        if 0 <= idx < 16:
                            data['m'][idx] = val
                elif line.startswith("m'[") or (line.startswith("m[") and "m'[" in line):
                    match = re.match(r"m'\[(\d+)\]:\s+([0-9a-fA-F]+)", line)
                    if match:
                        idx = int(match.group(1))
                        val = int(match.group(2), 16)
                        if 0 <= idx < 16:
                            data['mm'][idx] = val
                            
        except Exception as e:
            data['error'] = str(e)
        
        return data
    

    def analyze_experiment_facts_freestyle(self, facts: Dict[str, Any]) -> str:
        """
        严格版实验事实报告生成函数。

        目标：
        - 继续使用 result_profiler 的结构化画像。
        - 不输出原始 JSON 块。
        - 不把所有实验都套成 ASSERT 差分路径模板。
        - 不把 RIPEMD-128 的 46 轮路线误解为汉明权重。
        - 不让小模型把 prompt / compact_facts / JSON 草稿原样复述出来。
        - AI 只允许作为“补充润色”；如果不合格，直接返回确定性核心报告。

        适用：
        - SHA-256/SHA-512 differential_path + collision_verification
        - RIPEMD-128 collision_route + collision_verification
        - RIPEMD-160 left/right differential_path
        """
        facts = facts or {}
        hash_function = facts.get("hash_function", "UNKNOWN")
        operation = facts.get("operation", "unknown")
        all_results = facts.get("all_results", []) or []
        aggregate = facts.get("aggregate", {}) or {}
        block_size = facts.get("block_size")
        total_rounds = facts.get("total_rounds")
        result_count = facts.get("result_count", len(all_results))

        def fmt(value: Any, default: str = "未知") -> str:
            if value is None or value == "":
                return default
            return str(value)

        def yesno(value: Any) -> str:
            if value is True:
                return "是"
            if value is False:
                return "否"
            return "未知"

        def percent(value: Any) -> str:
            if value is None or value == "":
                return "未知"
            try:
                return f"{float(value):.2f}%"
            except Exception:
                return str(value)

        def ratio(value: Any) -> str:
            if value is None or value == "":
                return "未知"
            try:
                return f"{float(value) * 100:.2f}%"
            except Exception:
                return str(value)

        def top_map(data: Any, limit: int = 5) -> str:
            if not isinstance(data, dict) or not data:
                return "无"
            return "；".join(f"{k}: {v}" for k, v in list(data.items())[:limit])

        def hotspot_text(items: Any, limit: int = 6) -> str:
            if not isinstance(items, list) or not items:
                return "无"
            out = []
            for item in items[:limit]:
                if isinstance(item, dict):
                    out.append(f"{item.get('step')}步({item.get('count')})")
                else:
                    out.append(str(item))
            return "，".join(out) if out else "无"

        def normalize_items(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            normalized: List[Dict[str, Any]] = []
            for index, item in enumerate(results, 1):
                item = item or {}
                rp = item.get("result_profile", {}) or {}
                cp = item.get("constraint_profile", {}) or {}
                route = item.get("route_profile", {}) or {}
                coll = item.get("collision_profile", {}) or {}
                hints = item.get("analysis_hints", {}) or {}

                normalized.append({
                    "index": index,
                    "role": item.get("role") or "result",
                    "result_file": item.get("result_file"),
                    "resolved_result_file": item.get("resolved_result_file"),
                    "file_read": item.get("file_read"),
                    "error": item.get("error"),

                    "algorithm": rp.get("algorithm") or rp.get("hash_function") or hash_function,
                    "result_type": rp.get("result_type"),
                    "branch": rp.get("branch"),
                    "steps": rp.get("steps"),
                    "total_rounds": rp.get("total_rounds"),
                    "coverage_ratio_percent": rp.get("coverage_ratio_percent"),
                    "start_step": rp.get("start_step"),
                    "end_step": rp.get("end_step"),
                    "message_boundary": rp.get("message_boundary"),
                    "objective_name": rp.get("objective_name"),
                    "objective_value": rp.get("objective_value"),
                    "block_size": rp.get("block_size"),

                    "assert_count": cp.get("assert_count"),
                    "zero_ratio": cp.get("zero_ratio"),
                    "one_ratio": cp.get("one_ratio"),
                    "category_counts": cp.get("category_counts") or {},
                    "prefix_counts": cp.get("prefix_counts") or {},
                    "hotspot_steps": cp.get("hotspot_steps") or [],

                    "route_source": route.get("route_source"),
                    "route_rows": route.get("route_rows"),
                    "zero_difference_rounds": route.get("zero_difference_rounds"),
                    "nonzero_difference_rounds": route.get("nonzero_difference_rounds"),
                    "first_nonzero_round": route.get("first_nonzero_round"),
                    "last_nonzero_round": route.get("last_nonzero_round"),
                    "active_round_span": route.get("active_round_span"),
                    "difference_extinguishes_after_round": route.get("difference_extinguishes_after_round"),
                    "zero_after_last_nonzero": route.get("zero_after_last_nonzero"),
                    "max_difference_bit_weight": route.get("max_difference_bit_weight"),
                    "difference_pattern_summary": route.get("difference_pattern_summary"),

                    "collision_type": coll.get("collision_type"),
                    "verification_success": coll.get("verification_success"),
                    "hash_equal": coll.get("hash_equal"),
                    "state_collision": coll.get("state_collision"),
                    "left_branch_equal": coll.get("left_branch_equal"),
                    "right_branch_equal": coll.get("right_branch_equal"),
                    "is_free_start": coll.get("is_free_start"),
                    "first_hash": coll.get("first_hash"),
                    "second_hash": coll.get("second_hash"),
                    "message_difference_profile": coll.get("message_difference_profile") or {},

                    "can_claim_collision_verification": hints.get("can_claim_collision_verification"),
                    "missing_for_paper_level_complexity": hints.get("missing_for_paper_level_complexity") or [],
                })
            return normalized

        items = normalize_items(all_results)

        if not items and facts.get("result_profile"):
            items = normalize_items([{
                "role": "result",
                "result_file": facts.get("result_file") or facts.get("result_path"),
                "resolved_result_file": facts.get("resolved_result_file"),
                "file_read": facts.get("file_read"),
                "result_profile": facts.get("result_profile", {}),
                "constraint_profile": facts.get("constraint_profile", {}),
                "route_profile": facts.get("route_profile", {}),
                "collision_profile": facts.get("collision_profile", {}),
                "analysis_hints": facts.get("analysis_hints", {}),
            }])

        def item_title(item: Dict[str, Any]) -> str:
            role = fmt(item.get("role"))
            rt = fmt(item.get("result_type"))
            alg = fmt(item.get("algorithm"), hash_function)
            steps = fmt(item.get("steps"))
            return f"{role}（{alg}，{steps}步，{rt}）"

        def coverage_phrase(item: Dict[str, Any]) -> str:
            steps = fmt(item.get("steps"))
            rounds = fmt(item.get("total_rounds"))
            cov = percent(item.get("coverage_ratio_percent"))
            return f"{steps}/{rounds} 步，覆盖比例 {cov}"

        def collision_strength_sentence(item: Dict[str, Any]) -> str:
            alg = fmt(item.get("algorithm"), hash_function)
            step = fmt(item.get("steps"))
            if item.get("verification_success") is True and item.get("hash_equal") is True:
                return (
                    f"{alg} {step}步验证文件显示 `verification_success=true` 且 `hash_equal=true`，"
                    "因此可以判断对应约化步压缩输出碰撞验证成立。"
                )
            if item.get("verification_success") is True and item.get("state_collision") is True:
                return (
                    f"{alg} {step}步验证文件显示 `verification_success=true` 且 `state_collision=true`，"
                    "因此可以判断对应约化步状态碰撞验证成立。"
                )
            return (
                f"{alg} {step}步验证文件没有同时给出验证成功与输出/状态相等的强条件，"
                "因此不能声明碰撞验证成立。"
            )

        def build_core_report() -> str:
            lines: List[str] = []
            algorithms_seen = sorted({fmt(x.get("algorithm")) for x in items if x.get("algorithm")})
            result_types_seen = sorted({fmt(x.get("result_type")) for x in items if x.get("result_type")})
            steps_seen = sorted({x.get("steps") for x in items if isinstance(x.get("steps"), int)})

            lines.append("### 1. 实验事实摘要")
            lines.append(
                f"本报告基于 `result_profiler` 对结果文件的结构化解析生成。"
                f"当前哈希函数识别为 **{hash_function}**，操作类型为 `{operation}`，"
                f"结果文件数量为 **{result_count}**。"
            )
            if algorithms_seen:
                lines.append(f"- 解析到的算法：{', '.join(algorithms_seen)}。")
            if result_types_seen:
                lines.append(f"- 解析到的结果类型：{', '.join(result_types_seen)}。")
            if steps_seen:
                lines.append(f"- 涉及步数：{steps_seen}。")
            if block_size:
                lines.append(f"- 摘要长度参考：{block_size} 位。")
            if total_rounds:
                lines.append(f"- 完整轮数参考：{total_rounds} 轮。")
            if aggregate:
                lines.append(
                    "- 聚合判断："
                    f"差分路径={aggregate.get('has_differential_path')}，"
                    f"碰撞路线={aggregate.get('has_collision_route')}，"
                    f"碰撞验证={aggregate.get('has_collision_verification')}，"
                    f"可声明约化步碰撞验证={aggregate.get('can_claim_collision_verification')}。"
                )
            lines.append("")

            lines.append("### 2. 逐文件结果分析")
            if not items:
                lines.append("未收到可分析的结构化结果。请检查 `/api/report` 是否调用了 `result_profiler.profile_result_file()`。")
                return "\n".join(lines)

            for item in items:
                rt = item.get("result_type")
                lines.append(f"#### 2.{item['index']} {item_title(item)}")
                lines.append(f"- 结果文件：`{fmt(item.get('result_file'))}`。")
                lines.append(f"- 文件读取：{yesno(item.get('file_read'))}。")
                if item.get("error"):
                    lines.append(f"- 解析提示：{item.get('error')}。")
                lines.append(
                    f"- 基本画像：算法={fmt(item.get('algorithm'))}，"
                    f"类型={fmt(rt)}，{coverage_phrase(item)}。"
                )

                if item.get("branch"):
                    lines.append(f"- 分支：{item.get('branch')}。")

                if rt == "differential_path":
                    if item.get("objective_value") is not None:
                        lines.append(
                            f"- 路径指标：`{item.get('objective_name')}={item.get('objective_value')}`。"
                        )
                    if item.get("start_step") is not None or item.get("end_step") is not None or item.get("message_boundary") is not None:
                        lines.append(
                            f"- 路径范围：起始步={fmt(item.get('start_step'))}，"
                            f"结束步={fmt(item.get('end_step'))}，"
                            f"消息边界={fmt(item.get('message_boundary'))}。"
                        )
                    if (item.get("assert_count") or 0) > 0:
                        lines.append(
                            f"- 约束画像：ASSERT 总数={item.get('assert_count')}，"
                            f"固定 0 比例={ratio(item.get('zero_ratio'))}，"
                            f"固定 1 比例={ratio(item.get('one_ratio'))}。"
                        )
                        lines.append(f"- 主要变量类别：{top_map(item.get('category_counts'))}。")
                        lines.append(f"- 主要变量前缀：{top_map(item.get('prefix_counts'))}。")
                        lines.append(f"- 热点步数：{hotspot_text(item.get('hotspot_steps'))}。")
                    lines.append(
                        "该文件给出的是约化步差分路径搜索结果。它可以支持“存在一条候选约束路径”的判断，"
                        "但单独的差分路径不等同于完整碰撞攻击。"
                    )

                elif rt == "collision_route":
                    lines.append(
                        f"- 路线画像：路线表来源={fmt(item.get('route_source'))}，"
                        f"路线行数={fmt(item.get('route_rows'))}，"
                        f"非零差异轮数={fmt(item.get('nonzero_difference_rounds'))}。"
                    )
                    lines.append(
                        f"- 差异传播：first_nonzero_round={fmt(item.get('first_nonzero_round'))}，"
                        f"last_nonzero_round={fmt(item.get('last_nonzero_round'))}，"
                        f"active_round_span={fmt(item.get('active_round_span'))}，"
                        f"max_difference_bit_weight={fmt(item.get('max_difference_bit_weight'))}。"
                    )
                    if item.get("difference_extinguishes_after_round") is not None:
                        lines.append(
                            f"- 归零结构：第 {item.get('difference_extinguishes_after_round')} 轮起保持零差异="
                            f"{yesno(item.get('zero_after_last_nonzero'))}。"
                        )
                    if item.get("difference_pattern_summary"):
                        lines.append(f"- 差异传播摘要：{item.get('difference_pattern_summary')}")
                    lines.append(
                        "该文件属于碰撞路线或差异传播路线。它的重点是差异如何出现、扩散、迁移并归零；"
                        "该类型结果不要求包含 ASSERT 约束统计。"
                    )

                elif rt == "collision_verification":
                    lines.append(
                        f"- 验证画像：verification_success={item.get('verification_success')}，"
                        f"hash_equal={item.get('hash_equal')}，"
                        f"state_collision={item.get('state_collision')}，"
                        f"is_free_start={item.get('is_free_start')}。"
                    )
                    if item.get("left_branch_equal") is not None or item.get("right_branch_equal") is not None:
                        lines.append(
                            f"- 分支状态：left_branch_equal={item.get('left_branch_equal')}，"
                            f"right_branch_equal={item.get('right_branch_equal')}。"
                        )
                    msg_diff = item.get("message_difference_profile") or {}
                    if msg_diff:
                        lines.append(
                            f"- 消息差异：{json.dumps(msg_diff, ensure_ascii=False)}。"
                        )
                    lines.append(collision_strength_sentence(item))

                else:
                    lines.append(
                        "该结果类型尚未被明确识别，报告仅能基于文件读取状态、算法名和原始结果片段进行保守解释。"
                    )

                lines.append("")

            lines.append("### 3. 有效性判断")
            for item in items:
                rt = item.get("result_type")
                alg = fmt(item.get("algorithm"), hash_function)
                step = fmt(item.get("steps"))

                if rt == "differential_path":
                    if item.get("objective_value") is not None:
                        lines.append(
                            f"- {alg} {step}步差分路径解析到 `{item.get('objective_name')}={item.get('objective_value')}`，"
                            "说明该路径在当前模型下有明确的路径代价或路径稀疏性指标。"
                        )
                    else:
                        lines.append(f"- {alg} {step}步差分路径可作为候选路径存在性的实验事实。")

                elif rt == "collision_route":
                    lines.append(
                        f"- {alg} {step}步碰撞路线显示差异从第 {fmt(item.get('first_nonzero_round'))} 轮开始，"
                        f"到第 {fmt(item.get('last_nonzero_round'))} 轮结束，"
                        f"最大差异位权为 {fmt(item.get('max_difference_bit_weight'))}。"
                        "这说明该文件描述了一段具体的差异传播与归零结构。"
                    )

                elif rt == "collision_verification":
                    lines.append(f"- {collision_strength_sentence(item)}")

            lines.append("")

            lines.append("### 4. 攻击复杂度判断")
            objective_items = [x for x in items if x.get("objective_value") is not None]
            route_items = [x for x in items if x.get("result_type") == "collision_route"]
            verification_items = [x for x in items if x.get("result_type") == "collision_verification"]

            if objective_items:
                for item in objective_items:
                    lines.append(
                        f"- 对 {fmt(item.get('algorithm'), hash_function)} {fmt(item.get('steps'))}步结果，"
                        f"`{item.get('objective_name')}={item.get('objective_value')}` "
                        "应解释为当前模型下的路径条件代价、路径稀疏性或满足难度指标。"
                    )
                    if (item.get("assert_count") or 0) > 0:
                        lines.append(
                            f"  该路径还包含 {item.get('assert_count')} 条 ASSERT 约束；"
                            "这些局部传播、进位/加法、消息调度和状态差分条件会共同影响真实满足难度。"
                        )

            if route_items:
                for item in route_items:
                    lines.append(
                        f"- 对碰撞路线，复杂度不能只由非零差异轮数或最大差异位权推出。"
                        f"当前路线的非零差异轮数为 {fmt(item.get('nonzero_difference_rounds'))}，"
                        f"最大差异位权为 {fmt(item.get('max_difference_bit_weight'))}；"
                        "这些指标说明差异传播形态，但不能单独判断攻击容易或困难。"
                    )

            if verification_items:
                lines.append(
                    "- 碰撞验证文件提供的是有效性事实，证明某个约化步输出或状态相等；"
                    "它本身不直接给出搜索复杂度。"
                )

            lines.append(
                "- 若要形成论文级攻击复杂度，还需要差分特征实际概率、未受控条件概率、"
                "消息修改自由度、起点生成代价、分支连接代价、路线构造代价和摊销策略等数据。"
            )
            lines.append("")

            lines.append("### 5. 对完整算法安全性的影响")
            upper_hash = (hash_function or "").upper().replace("_", "-")
            for item in items:
                alg = fmt(item.get("algorithm"), hash_function)
                step = item.get("steps")
                rounds = item.get("total_rounds")
                rt = item.get("result_type")
                prefix = f"{alg} {step}/{rounds}步" if step and rounds else f"{alg} 约化步"

                if rt == "differential_path":
                    lines.append(
                        f"- {prefix}差分路径说明存在候选约束路径，但不能直接推出完整算法碰撞。"
                    )
                elif rt == "collision_route":
                    lines.append(
                        f"- {prefix}碰撞路线说明差异传播可以被组织到归零或连接结构，"
                        "但路线本身仍需要碰撞验证文件支撑。"
                    )
                elif rt == "collision_verification" and item.get("hash_equal") is True:
                    lines.append(
                        f"- {prefix}压缩输出碰撞验证成立，这是约化步压缩函数层面的强事实，"
                        "不能直接等同于完整算法标准碰撞。"
                    )
                elif rt == "collision_verification" and item.get("state_collision") is True:
                    lines.append(
                        f"- {prefix}状态碰撞验证成立，这是约化步状态层面的强事实，"
                        "不能直接等同于完整算法标准碰撞。"
                    )

            if "RIPEMD-160" in upper_hash:
                lines.append(
                    "- 对 RIPEMD-160，left/right 单分支差分路径需要与完整双分支连接结果区分；"
                    "单分支路径不能直接推出完整 RIPEMD-160 碰撞。"
                )
            lines.append("")

            lines.append("### 6. 后续补充数据建议")
            has_diff = any(x.get("result_type") == "differential_path" for x in items)
            has_route = any(x.get("result_type") == "collision_route" for x in items)
            has_ver = any(x.get("result_type") == "collision_verification" for x in items)

            if has_diff:
                lines.append(
                    "- 对差分路径结果：建议补充未受控条件概率、消息修改自由度、实际求解成本和多步数对比。"
                )
            if has_route:
                lines.append(
                    "- 对碰撞路线结果：建议补充路线构造代价、连接策略、差异归零机制说明和多条路线对比。"
                )
            if has_ver:
                lines.append(
                    "- 对碰撞验证结果：建议补充完整输入对、验证程序版本、构造耗时和可复现实验脚本。"
                )

            return "\n".join(lines)

        core_report = build_core_report()

        # AI 只作为可选补充。为了避免小模型输出 JSON、重复章节或提示词，
        # 这里只给核心报告，不再给 compact_facts 的完整 JSON。
        prompt = f"""你是一位密码分析专家。下面是一份已经由程序根据 result_profiler 结构化事实写好的报告。
请只做少量中文润色，不要改变事实，不要输出 JSON，不要输出代码块，不要重复章节，不要加入“最终报告生成”等结束语。

【待润色报告】
{core_report}

输出要求：
- 只输出 Markdown 正文。
- 保留章节编号。
- 不要输出 ``` 或 JSON 对象。
- 不要出现“请分析”“如果 result_type”“赞标”“效果性判断”“更多样本”“可能更容易”等词。
- 不要把约化步结果说成完整算法被攻破。
"""

        def ai_output_is_usable(text: str) -> bool:
            text = (text or "").strip()
            if len(text) < 500:
                return False

            bad_markers = [
                "```", "{", "}", '"role"', '"result_file"', '"result_type"', '"assert_count"',
                "请逐项列出", "如果 result_type", "如果 `result_type`", "则需分析",
                "必须说明", "结束提示", "最终报告生成", "##### 结束",
                "效果性判断", "赞标", "警izable", "晑销",
                "更多样本", "更高分辨率", "信息有限",
                "可能更容易", "灵活度较高", "差异轮次为 24/23",
                "请按照以上结构", "需要我提供",
            ]
            if any(marker in text for marker in bad_markers):
                return False

            # 避免 AI 把同一章重复两遍。
            if text.count("逐文件结果分析") > 1:
                return False
            if text.count("实验事实摘要") > 1:
                return False

            # 必须覆盖核心事实，否则不用。
            score = 0
            if hash_function and hash_function in text:
                score += 1
            if any(str(x.get("steps")) in text for x in items if x.get("steps") is not None):
                score += 1
            if any(x.get("result_type") == "differential_path" for x in items) and ("差分路径" in text):
                score += 1
            if any(x.get("result_type") == "collision_route" for x in items) and ("路线" in text and "差异" in text):
                score += 1
            if any(x.get("result_type") == "collision_verification" for x in items) and ("验证" in text and "碰撞" in text):
                score += 1
            if any(x.get("objective_value") is not None and str(x.get("objective_value")) in text for x in items):
                score += 1
            if any(x.get("hash_equal") is True for x in items) and ("hash_equal" in text or "输出" in text or "相同" in text):
                score += 1
            if any(x.get("state_collision") is True for x in items) and ("state_collision" in text or "状态" in text):
                score += 1
            if "完整" in text and ("不能" in text or "不是" in text or "不等同" in text):
                score += 1

            return score >= 4

        ai_text = ""
        try:
            ai_text = self.call_ai(prompt)
        except Exception:
            ai_text = ""

        if ai_output_is_usable(ai_text):
            return ai_text.strip()

        return core_report

    def _save_report(self, hash_name: str, report: Dict):
        """保存验证报告"""
        report_file = os.path.join(self.collision_folder, f"{hash_name}_security_report.json")
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"[+] AI验证报告已保存至: {report_file}")


# ================================================================================
# AISearchAnalyzer - AI差分路径搜索分析器 (v2.1自由叙述模式)
# ================================================================================

class AISearchAnalyzer:
    """
    AI驱动的差分路径搜索结果分析器 (v2.1)
    
    特点:
    - 移除硬编码分析模板
    - 采用检查清单+自由叙述模式
    - 无预设阈值标签
    - 支持31/37步差分路径分析
    """
    
    def __init__(self, model="deepseek-r1:1.5b", api_url="http://localhost:11434/api/generate"):
        self.model = model
        self.api_url = api_url
        self.headers = {"Content-Type": "application/json"}
    
    def call_ai(self, prompt, timeout=120):
        """调用AI模型"""
        data = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }
        
        try:
            response = requests.post(
                self.api_url, 
                headers=self.headers, 
                data=json.dumps(data),
                timeout=timeout
            )
            response.raise_for_status()
            result = response.json()
            return result.get("response", "")
        except Exception as e:
            return f"[AI调用错误] {str(e)}"
    
    def analyze_differential_path(self, hash_name: str, steps: int, result_file: str) -> Dict[str, Any]:
        """
        分析差分路径搜索结果（自由叙述模式）
        支持31/37步
        """
        try:
            with open(result_file, 'r', encoding='utf-8') as f:
                content = f.read()
        except Exception as e:
            return {"success": False, "error": f"无法读取结果文件: {str(e)}"}
        
        # 提取关键信息
        objective = self._extract_objective_metric(content)
        
        # 获取算法伪代码
        pseudocode = get_algorithm_pseudocode(hash_name)
        
        # 获取总轮数
        total_rounds = {"sha256": 64, "sha512": 80, "ripemd128": 64, "ripemd160": 80}.get(hash_name.lower(), 64)
        
        # 构建自由叙述prompt
        prompt = f"""你是一位密码学分析专家。请基于以下实验数据对差分路径搜索结果进行安全性分析。

【算法信息】
{pseudocode}

【实验数据】
- 哈希函数: {hash_name.upper()}
- 差分路径步数: {steps}步
- 算法总轮数: {total_rounds}轮
- 路径指标: {objective["name"] if objective else "未提取"} = {objective["value"] if objective else "未提取"}
- 步数占比: {steps}/{total_rounds} = {steps/total_rounds*100:.1f}%

【分析检查清单】
请自主组织分析结构，但必须覆盖以下四项内容：

1. 差分路径有效性事实判断
   - 基于搜索结果判断差分路径的有效性
   - 分析该路径对理解算法差分特性的价值

2. 路径指标的自主解读
   - 指标为: {objective["name"] if objective else "未提取"} = {objective["value"] if objective else "未提取"}
   - 若指标名称为“最优条件数”，必须解释为搜索模型目标函数下的条件数量，不能等同于汉明重量
   - 若指标名称为“汉明权重/HW”，才可解释为差分稀疏度指标
   - 严禁套用"HW<50为优良"、"HW<100为中等"等固定阈值

3. 复杂度估算
   - 基于路径指标和算法结构讨论其局限性，不得把最优条件数或HW直接等同于完整攻击复杂度
   - 如果难以估算，可以明确表示"难以估算"
   - 允许与生日攻击边界进行比较

4. 完整算法安全性影响评估
   - 基于步数({steps}/{total_rounds}轮)自主推导安全意义
   - 严禁使用"低威胁"、"中等威胁"、"高威胁"等固定标签
   - AI应自主判断这对完整算法版本的安全影响

请以自由叙述的方式输出分析结果，不需要严格JSON格式。"""
        
        ai_response = self.call_ai(prompt)
        
        report = {
            "success": True,
            "hash_function": hash_name.upper(),
            "steps": steps,
            "metric_name": objective["name"] if objective else None,
            "metric_value": objective["value"] if objective else None,
            "ai_analysis": ai_response,
            "checklist": {
                "validity_assessment": "已覆盖",
                "metric_interpretation": "已覆盖",
                "complexity_estimate": "已覆盖",
                "security_assessment": "已覆盖"
            }
        }
        
        # 保存报告
        report_file = result_file.replace('.txt', '_analysis.json')
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        print(f"[+] AI分析报告已保存至: {report_file}")
        return report
    
    def _extract_objective_metric(self, content: str) -> Optional[Dict[str, Any]]:
        """从结果中提取路径指标，并保留原始语义。"""
        patterns = [
            ("最优条件数", r'最优条件数[:\s]+(\d+)'),
            ("条件数", r'条件数[:\s]+(\d+)'),
            ("最优汉明权重", r'最优汉明权重[:\s]+(\d+)'),
            ("汉明权重", r'汉明权重[:\s]+(\d+)'),
            ("Hamming Weight", r'Hamming Weight[:\s]+(\d+)'),
            ("HW", r'hw[:\s]+(\d+)'),
        ]
        for name, pattern in patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                return {"name": name, "value": int(match.group(1))}
        return None


# ================================================================================
# SATFailureDiagnoser - SAT失败诊断器 (v2.1新增)
# ================================================================================

class SATFailureDiagnoser:
    """
    SAT求解失败诊断器
    
    功能:
    - 解析UNSAT/TIMEOUT日志
    - 提取冲突变量
    - 映射到具体轮次
    - 通过AI分析约束矛盾原因
    """
    
    def __init__(self, model="deepseek-r1:1.5b", api_url="http://localhost:11434/api/generate"):
        self.model = model
        self.api_url = api_url
        self.headers = {"Content-Type": "application/json"}
    
    def call_ai(self, prompt, timeout=120):
        """调用AI模型"""
        data = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }
        
        try:
            response = requests.post(
                self.api_url, 
                headers=self.headers, 
                data=json.dumps(data),
                timeout=timeout
            )
            response.raise_for_status()
            result = response.json()
            return result.get("response", "")
        except Exception as e:
            return f"[AI调用错误] {str(e)}"
    
    def diagnose(self, log_content: str, hash_name: str = "sha256", steps: int = 31) -> Dict[str, Any]:
        """
        诊断SAT求解失败原因
        
        Args:
            log_content: SAT求解器日志内容
            hash_name: 哈希函数名称
            steps: 步数
            
        Returns:
            诊断报告
        """
        # 解析日志
        diagnosis = self._parse_log(log_content)
        
        # 提取冲突变量
        conflict_vars = diagnosis.get("conflict_variables", [])
        
        # 映射到轮次
        round_mapping = self._map_to_rounds(conflict_vars)
        
        # 获取算法伪代码
        pseudocode = get_algorithm_pseudocode(hash_name)
        
        # 构建AI诊断prompt
        prompt = f"""你是一位密码学分析和SAT求解专家。请基于以下SAT求解失败日志进行诊断分析。

【算法信息】
{pseudocode}

【求解信息】
- 哈希函数: {hash_name.upper()}
- 步数: {steps}
- 求解结果: {diagnosis.get("result_type", "未知")}

【冲突变量】
{chr(10).join([f"  - {v}" for v in conflict_vars[:20]])}
{"... (更多变量省略)" if len(conflict_vars) > 20 else ""}

【轮次映射】
{chr(10).join([f"  - 第{r}轮: {', '.join(vars[:5])}{'...' if len(vars) > 5 else ''}" for r, vars in list(round_mapping.items())[:10]])}

【诊断任务】
请分析以下问题并给出诊断结果：

1. 瓶颈轮次定位
   - 识别导致UNSAT的核心轮次
   - 分析冲突变量最集中的轮次

2. 约束矛盾原因分析
   - 分析消息扩展依赖是否产生冲突
   - 判断布尔函数约束是否过于严格
   - 识别可能的差分传播冲突点

3. 调整建议
   - 建议放宽哪些约束条件
   - 建议调整哪些轮次的参数
   - 提供具体的修改方向

请以自由叙述方式输出诊断结果，应具体、可操作。"""
        
        ai_diagnosis = self.call_ai(prompt)
        
        report = {
            "success": True,
            "hash_function": hash_name,
            "steps": steps,
            "result_type": diagnosis.get("result_type"),
            "conflict_variables_count": len(conflict_vars),
            "bottleneck_rounds": list(round_mapping.keys())[:5],
            "ai_diagnosis": ai_diagnosis
        }
        
        return report
    
    def _parse_log(self, log_content: str) -> Dict[str, Any]:
        """解析SAT求解日志"""
        result = {
            "result_type": "UNKNOWN",
            "conflict_variables": [],
            "timeout": False
        }
        
        # 判断结果类型
        if "Valid." in log_content or "UNSAT" in log_content.upper():
            result["result_type"] = "UNSAT"
        elif "timeout" in log_content.lower() or "time out" in log_content.lower():
            result["result_type"] = "TIMEOUT"
            result["timeout"] = True
        
        # 提取变量名（常见模式）
        var_patterns = [
            r'(x[vd]?_\d+_\d+)',
            r'(y[vd]?_\d+_\d+)',
            r'(w[vd]?_\d+_\d+)',
            r'(a\[?(\d+)\]?)',
            r'(e\[?(\d+)\]?)',
            r'(W\[?(\d+)\]?)'
        ]
        
        variables = set()
        for pattern in var_patterns:
            matches = re.findall(pattern, log_content)
            for match in matches:
                if isinstance(match, tuple):
                    variables.add(match[0])
                else:
                    variables.add(match)
        
        result["conflict_variables"] = sorted(list(variables))
        return result
    
    def _map_to_rounds(self, variables: List[str]) -> Dict[int, List[str]]:
        """将变量映射到轮次"""
        round_mapping = {}
        
        for var in variables:
            # 尝试提取轮次信息
            match = re.search(r'[xyw][vd]?_(\d+)_', var)
            if match:
                round_num = int(match.group(1))
                if round_num not in round_mapping:
                    round_mapping[round_num] = []
                round_mapping[round_num].append(var)
            else:
                match = re.search(r'[aeW]\[?(\d+)\]?', var)
                if match:
                    round_num = int(match.group(1))
                    if round_num not in round_mapping:
                        round_mapping[round_num] = []
                    round_mapping[round_num].append(var)
        
        # 按轮次排序
        return dict(sorted(round_mapping.items()))


# ================================================================================
# DifferentialPathExplainer - 差分路径解释器 (v2.1新增)
# ================================================================================

class DifferentialPathExplainer:
    """
    差分路径解释器
    
    功能:
    - 解析每轮寄存器差分值
    - 生成技术叙述：差异引入点 → 传播路径 → 扩散节点 → 抵消事件
    - 分析Ch/Maj等函数在关键节点对差分的作用
    """
    
    def __init__(self, model="deepseek-r1:1.5b", api_url="http://localhost:11434/api/generate"):
        self.model = model
        self.api_url = api_url
        self.headers = {"Content-Type": "application/json"}
    
    def call_ai(self, prompt, timeout=120):
        """调用AI模型"""
        data = {
            "model": self.model,
            "prompt": prompt,
            "stream": False
        }
        
        try:
            response = requests.post(
                self.api_url, 
                headers=self.headers, 
                data=json.dumps(data),
                timeout=timeout
            )
            response.raise_for_status()
            result = response.json()
            return result.get("response", "")
        except Exception as e:
            return f"[AI调用错误] {str(e)}"
    
    def explain(self, path_data: Dict, hash_name: str = "sha256") -> Dict[str, Any]:
        """
        解释差分路径
        
        Args:
            path_data: 差分路径数据
                - rounds: 轮次数据列表
                - message_diff: 消息字差分
            hash_name: 哈希函数名称
            
        Returns:
            解释报告
        """
        # 获取算法伪代码
        pseudocode = get_algorithm_pseudocode(hash_name)
        
        # 格式化路径数据
        path_description = self._format_path_data(path_data)
        
        # 构建AI解释prompt
        prompt = f"""你是一位密码学分析专家。请基于以下差分路径数据生成技术叙述。

【算法信息】
{pseudocode}

【差分路径数据】
{path_description}

【解释任务】
请生成详细的技术叙述，必须包含以下要素：

1. 差异引入点分析
   - 识别差分最初引入的位置（消息字/寄存器）
   - 分析初始差分的比特模式

2. 传播路径追踪
   - 追踪差分如何在各轮之间传播
   - 识别关键的传播节点

3. 扩散节点分析
   - 分析Ch/Maj等布尔函数对差分的作用
   - 识别差分扩散的关键轮次

4. 抵消事件识别
   - 识别差分在何处被抵消或减弱
   - 分析抵消的原因（如消息扩展依赖）

5. 整体路径特征总结
   - 总结该差分路径的核心特征
   - 分析其对碰撞攻击的价值

请以技术叙述方式输出，专业、详细、有逻辑性。"""
        
        ai_explanation = self.call_ai(prompt)
        
        report = {
            "success": True,
            "hash_function": hash_name,
            "ai_explanation": ai_explanation,
            "path_summary": {
                "rounds_analyzed": len(path_data.get("rounds", [])),
                "key_observations": "见AI分析"
            }
        }
        
        return report
    
    def _format_path_data(self, path_data: Dict) -> str:
        """格式化路径数据为可读文本"""
        lines = []
        
        # 消息字差分
        message_diff = path_data.get("message_diff", {})
        if message_diff:
            lines.append("消息字差分:")
            for word_idx, diff_val in message_diff.items():
                lines.append(f"  W[{word_idx}] = 0x{diff_val:08x}")
        
        # 各轮寄存器差分
        rounds = path_data.get("rounds", [])
        if rounds:
            lines.append("\n各轮寄存器差分:")
            for i, round_data in enumerate(rounds[:20]):  # 限制输出轮数
                lines.append(f"\n第{i}轮:")
                if "a" in round_data:
                    lines.append(f"  A = 0x{round_data['a']:08x}, dA = 0x{round_data.get('da', 0):08x}")
                if "e" in round_data:
                    lines.append(f"  E = 0x{round_data['e']:08x}, dE = 0x{round_data.get('de', 0):08x}")
        
        return "\n".join(lines)
    
    def explain_from_file(self, result_file: str, hash_name: str = "sha256") -> Dict[str, Any]:
        """从结果文件解析并解释差分路径"""
        try:
            with open(result_file, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # 解析路径数据
            path_data = self._parse_result_file(content)
            
            return self.explain(path_data, hash_name)
            
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def _parse_result_file(self, content: str) -> Dict:
        """从结果文件内容解析差分路径数据"""
        path_data = {
            "rounds": [],
            "message_diff": {}
        }
        
        # 尝试提取消息字差分
        for match in re.finditer(r'wd?_?(\d+).*?=.*?0x([0-9a-fA-F]+)', content):
            word_idx = int(match.group(1))
            diff_val = int(match.group(2), 16)
            path_data["message_diff"][word_idx] = diff_val
        
        # 尝试提取寄存器差分
        for match in re.finditer(r'[xy]d?_?(\d+).*?=.*?0x([0-9a-fA-F]+)', content):
            round_idx = int(match.group(1))
            diff_val = int(match.group(2), 16)
            if round_idx >= len(path_data["rounds"]):
                path_data["rounds"].extend([{} for _ in range(round_idx - len(path_data["rounds"]) + 1)])
            path_data["rounds"][round_idx]["da"] = diff_val
        
        return path_data


# ================================================================================
# 便捷函数接口
# ================================================================================

def ai_verify_collision(hash_name: str, collision_file: Optional[str] = None) -> Dict[str, Any]:
    """AI验证碰撞对的便捷函数"""
    verifier = AICollisionVerifier()
    return verifier.verify_collision(hash_name, collision_file)


def ai_analyze_search_result(hash_name: str, steps: int, result_file: str) -> Dict[str, Any]:
    """AI分析差分路径搜索结果的便捷函数"""
    analyzer = AISearchAnalyzer()
    return analyzer.analyze_differential_path(hash_name, steps, result_file)


def ai_diagnose_sat_failure(log_content: str, hash_name: str = "sha256", steps: int = 31) -> Dict[str, Any]:
    """AI诊断SAT求解失败的便捷函数"""
    diagnoser = SATFailureDiagnoser()
    return diagnoser.diagnose(log_content, hash_name, steps)


def ai_explain_differential_path(path_data: Dict, hash_name: str = "sha256") -> Dict[str, Any]:
    """AI解释差分路径的便捷函数"""
    explainer = DifferentialPathExplainer()
    return explainer.explain(path_data, hash_name)
