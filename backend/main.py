#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
MD结构哈希函数自动化分析平台 - 主控制模块
================================================================================
功能: 提供MD结构哈希函数（SHA-256/512, RIPEMD-128/160等）的差分路径搜索、
      碰撞攻击验证与AI辅助安全性分析功能


================================================================================
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ai"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "modules"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "models"))
# 设置项目根目录
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# 设置环境路径
os.environ["PATH"] = os.path.join(os.path.dirname(__file__), "..", "bin", "lib") + os.pathsep + os.environ["PATH"]

import shutil
import fnmatch
import re
import time
import json
import subprocess
import platform
from configparser import ConfigParser
from typing import Dict, List, Optional, Tuple, Any

# 导入平台工具模块
from core.cipher_parser import parse_cipher_description_file
from core.SAT_util import search_res_path, set_cmd_str, set_search_result_folder, set_collision_result_folder, set_stp_path
from core.util import random_res_path
from core.hash import get_message_per_round_structure
from utils.error_handler import raise_error
from utils.result_profiler import profile_result_file

# 导入AI验证模块（路径修改）
try:
    from ai.ai_verifier import AICollisionVerifier, AISearchAnalyzer
    from ai.ai_config import get_ai_config, check_ai_service_available
    AI_MODULE_AVAILABLE = True
except ImportError as e:
    AI_MODULE_AVAILABLE = False
    print(f"[!] 警告: AI验证模块未加载: {str(e)}")


# ================================================================================
# 平台配置与初始化
# ================================================================================

def initialize_platform() -> None:
    conf = ConfigParser()
    conf.read(os.path.join(BASE_DIR, "config.ini"), encoding="utf-8")
    
    # 读取系统类型配置
    if not conf.has_option("system level", "system"):
        raise_error("config.ini中找不到[system level]system参数!")
    
    system_type = conf["system level"]["system"]
    set_cmd_str(system_type)
    
    # 初始化求解器二进制文件。原代码在缺少 bin_linux/bin_windows 时会直接导致后端启动失败，
    # 从而让前端显示 Failed to fetch。这里改为尽量初始化；真正分析时若求解器缺失，会返回明确错误。
    if not os.path.isdir("bin"):
        candidate_dirs = [
            os.path.join(BASE_DIR, f"bin_{system_type}"),
            os.path.join(os.path.dirname(BASE_DIR), f"bin_{system_type}"),
        ]
        source_dir = next((p for p in candidate_dirs if os.path.isdir(p)), None)
        if source_dir:
            shutil.copytree(source_dir, "bin")
            from core import SAT_util
            for solver in [SAT_util.CaDiCaL_cmd, SAT_util.stp_cmd, SAT_util.espresso_cmd]:
                if os.path.exists(solver):
                    os.chmod(solver, 0o777)
        else:
            os.makedirs("bin", exist_ok=True)
            print(f"[!] 未找到 bin_{system_type} 求解器目录，后端会继续启动；执行分析时请补充 bin/stp 等求解器。")
    
    # 配置STP求解器路径
    if conf.has_option("solver path", "stp_cmd"):
        stp_path = conf["solver path"]["stp_cmd"]
        stp_path = stp_path.replace("/", "\\") if system_type == "windows" else stp_path.replace("\\", "/")
        set_stp_path(stp_path, system_type)
    else:
        default_stp = ".\\bin\\stp.exe" if system_type == "windows" else "./bin/stp"
        set_stp_path(default_stp, system_type)
    
    # 设置结果输出目录
    if conf.has_option("log file path", "result_folder"):
        set_search_result_folder(conf["log file path"]["result_folder"])
    if not os.path.isdir("results/search_res"):
        os.makedirs("results/search_res")
    if not os.path.isdir("SAT_tmp"):
        os.makedirs("SAT_tmp")
    
    # 设置碰撞对存储目录
    if conf.has_option("collision path", "collision_folder"):
        set_collision_result_folder(conf["collision path"]["collision_folder"])
    else:
        set_collision_result_folder("./results/collision_pairs/")
    
    if not os.path.isdir("results/collision_pairs"):
        os.makedirs("results/collision_pairs")


# ================================================================================
# 支持的哈希函数定义
# ================================================================================

# 完整功能支持的哈希函数
FULL_SUPPORT_HASHES = {
    "sha256": {
        "name": "SHA-256",
        "description": "SHA-256哈希函数",
        "features": ["differential_search", "collision_analysis", "cdf_search"],
        "steps": [31, 37],
        "block_size": 256
    },
    "sha512": {
        "name": "SHA-512",
        "description": "SHA-512哈希函数",
        "features": ["differential_search", "collision_analysis"],
        "steps": [28, 31],
        "block_size": 512
    },
    "ripemd128": {
        "name": "RIPEMD-128",
        "description": "RIPEMD-128哈希函数",
        "features": ["differential_search", "collision_analysis"],
        "steps": [46],
        "block_size": 128
    },
    "ripemd160": {
        "name": "RIPEMD-160",
        "description": "RIPEMD-160哈希函数",
        "features": ["differential_search"],
        "steps": [18, 22],
        "block_size": 160
    }
}

# 仅CDF模式支持的哈希函数
CDF_ONLY_HASHES = {
    "sha0": {"name": "SHA-0", "description": "SHA-0哈希函数", "block_size": 160},
    "sha1": {"name": "SHA-1", "description": "SHA-1哈希函数", "block_size": 160},
    "sm3": {"name": "SM3", "description": "SM3国密哈希函数", "block_size": 256},
    "has160": {"name": "HAS-160", "description": "HAS-160哈希函数", "block_size": 160}
}


def get_supported_hashes() -> Dict[str, Dict]:
    """获取所有支持的哈希函数列表"""
    return {**FULL_SUPPORT_HASHES, **CDF_ONLY_HASHES}


def get_hash_features(hash_name: str) -> List[str]:
    """获取指定哈希函数支持的功能列表"""
    hash_name = hash_name.lower()
    if hash_name in FULL_SUPPORT_HASHES:
        return FULL_SUPPORT_HASHES[hash_name]["features"]
    elif hash_name in CDF_ONLY_HASHES:
        return ["cdf_search"]
    return []


# ================================================================================
# 哈希函数分析接口
# ================================================================================

class HashFunctionAnalyzer:
    """哈希函数分析器基类"""
    
    def __init__(self, hash_name: str):
        self.hash_name = hash_name.lower()
        self.features = get_hash_features(hash_name)
    
    def has_feature(self, feature: str) -> bool:
        """检查是否支持指定功能"""
        return feature in self.features
    
    def analyze(self, operation: str, params: Dict = None) -> Dict[str, Any]:
        """执行分析操作"""
        params = params or {}
    
        if operation == "differential_search":
            return self._differential_search(params)
        elif operation == "collision_analysis":
            return self._collision_analysis(params)
        elif operation == "cdf_search":
            return self._cdf_search(params)
        elif operation == "correctness_verify":
            return self._correctness_verify(params)
        else:
            return {"success": False, "error": f"不支持的操作: {operation}"}

    def _correctness_verify(self, params: Dict) -> Dict[str, Any]:
        """
        correct验证 - 直接运行correct模型
        仅支持特定步数（根据可用的correct_dc_model_*.py文件）
        """
        # 可用的correct模型配置
        available_correct_models = {
            "sha256": [31],        # 只有 correct_dc_model_31_256.py
            "sha512": [28, 31],    # correct_dc_model_28_512.py 和 correct_dc_model_31_512.py
        }

        steps = params.get("steps", 31)

        # 检查该哈希函数和步数是否支持correct验证
        if self.hash_name not in available_correct_models:
            return {"success": False, "error": f"{self.hash_name.upper()} 不支持correct验证"}

        if steps not in available_correct_models[self.hash_name]:
            available = available_correct_models[self.hash_name]
            return {
                "success": False,
                "error": f"{self.hash_name.upper()} {steps}步不支持correct验证。可用步数: {', '.join(map(str, available))}"
            }

        try:
            if self.hash_name == "sha256":
                from modules.sha256_search import SHA256Search
                searcher = SHA256Search(steps=steps)
                searcher.run_correct_only()
                return {
                    "success": True,
                    "message": f"SHA-256 {steps}步correct验证完成",
                    "steps": steps
                }
            elif self.hash_name == "sha512":
                from modules.sha512_search import SHA512Search
                searcher = SHA512Search(steps=steps)
                searcher.run_correct_only()
                return {
                    "success": True,
                    "message": f"SHA-512 {steps}步correct验证完成",
                    "steps": steps
                }
            else:
                return {"success": False, "error": f"{self.hash_name.upper()} 不支持correct验证"}
        except Exception as e:
            return {"success": False, "error": f"correct验证失败: {str(e)}"}

    def _differential_search(self, params: Dict) -> Dict[str, Any]:
        """差分路径搜索"""
        if self.hash_name == "sha256":
            return self._sha256_differential_search(params)
        elif self.hash_name == "sha512":
            return self._sha512_differential_search(params)
        elif self.hash_name == "ripemd128":
            return self._ripemd128_differential_search(params)
        elif self.hash_name == "ripemd160":
            return self._ripemd160_differential_search(params)
        return {"success": False, "error": "该哈希函数不支持差分路径搜索"}
    
    
    def _collision_analysis(self, params: Dict) -> Dict[str, Any]:
        """
        统一碰撞分析接口
        - SHA-256: 固定执行37步压缩函数碰撞验证
        - SHA-512: 固定执行28步碰撞验证
        - RIPEMD-128: 执行46步碰撞构造
        """
        if self.hash_name == "sha256":
            return self._sha256_collision_analysis(params)
        elif self.hash_name == "sha512":
            return self._sha512_collision_analysis(params)
        elif self.hash_name == "ripemd128":
            return self._ripemd128_collision_analysis(params)
        return {"success": False, "error": "该哈希函数不支持碰撞分析"}

    def _sha256_collision_analysis(self, params: Dict) -> Dict[str, Any]:
        """SHA-256碰撞分析 - 固定执行37步压缩函数碰撞验证"""
        try:
            steps = params.get("steps", 37)
            if steps != 37:
                return {
                    "success": False,
                    "error": "SHA-256碰撞验证仅支持37步"
                }

            from modules.sha256_search import SHA256CollisionVerify

            verifier = SHA256CollisionVerify(steps=37)
            return verifier.verify()

        except Exception as e:
            return {
                "success": False,
                "mode": "collision_verify",
                "algorithm": "SHA-256",
                "steps": 37,
                "error": str(e)
            }

    def _sha512_collision_analysis(self, params: Dict) -> Dict[str, Any]:
        """SHA-512碰撞分析 - 固定执行28步碰撞验证"""
        try:
            # 强制检查步数参数，若传入其他值则报错
            steps = params.get("steps", 28)
            if steps != 28:
                return {
                    "success": False, 
                    "error": "SHA-512碰撞分析仅支持28步验证"
                }

            from modules.sha512_search import SHA512CollisionVerify

            # 固定执行28步碰撞验证
            verifier = SHA512CollisionVerify()
            verifier.verify()

            return {
                "success": True,
                "mode": "collision_verify",
                "steps": 28,
                "message": "SHA-512 28步自由起始碰撞验证完成"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def _ripemd128_collision_analysis(self, params: Dict) -> Dict[str, Any]:
        """RIPEMD-128碰撞分析 - 执行46步碰撞构造"""
        try:
            from modules.ripemd128_46step import RIPEMD128CollisionAttack

            attack = RIPEMD128CollisionAttack()
            result = attack.construct_collision()

            if result:
                success = attack.verify_collision(result)
                return {
                    "success": success,
                    "mode": "collision_construct",
                    "steps": 46,
                    "message": "RIPEMD-128 46步碰撞构造与验证完成"
                }

            return {
                "success": False, 
                "error": "碰撞构造失败"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def _cdf_search(self, params: Dict) -> Dict[str, Any]:
        """CDF文件差分路径搜索"""
        # 检查该哈希函数是否支持CDF搜索
        if self.hash_name in ["sha512", "ripemd160"]:
            return {
                "success": False, 
                "error": f"{self.hash_name.upper()} 不支持CDF文件搜索模式"
            }
        
        cipher_path = params.get("cipher_path", f"./cipher/{self.hash_name}.cdf")
        steps = params.get("steps", 10)
        
        try:
            cipher_info, cipher, constraint_info, message_expand_info = parse_cipher_description_file(
                cipher_path, "diff_real", True
            )
            cipher_category, cipher_round_number, cipher_block_size = cipher_info
            
            from modules import main_hash
            
            result_file = search_res_path(self.hash_name, "diff_real", True, steps)
            main_hash.do_cryptanalysis(cipher, self.hash_name, cipher_block_size, steps, 
                                       constraint_info, message_expand_info)
            
            return {
                "success": True,
                "result_file": result_file,
                "steps": steps,
                "message": f"CDF差分路径搜索完成，结果保存至: {result_file}"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    # SHA-256专用方法
    def _sha256_differential_search(self, params: Dict) -> Dict[str, Any]:
        """SHA-256差分路径搜索 - 支持31/37步"""
        try:
            from modules.sha256_search import SHA256Search
            steps = int(params.get("steps", 31))
            if steps == 36:
                return {
                    "success": False,
                    "error": "SHA-256 36步差分路径搜索已从平台中禁用：当前集成代码没有可与文献严格对照的36步搜索模型。请使用31步或37步。",
                    "supported_steps": [31, 37]
                }
            searcher = SHA256Search(steps=steps)
            found, condition_count, path = searcher.search()
            return {
                "success": found,
                "metric_name": "最优条件数",
                "metric_value": condition_count,
                "condition_count": condition_count,
                "result_path": path,
                "steps": steps,
                "message": f"SHA-256 {steps}步搜索{'成功' if found else '未找到解'}；指标为最优条件数，不是汉明重量。"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    # SHA-512专用方法
    def _sha512_differential_search(self, params: Dict) -> Dict[str, Any]:
        """SHA-512差分路径搜索"""
        try:
            from modules.sha512_search import SHA512Search
            steps = params.get("steps", 28)
            searcher = SHA512Search(steps=steps)
            found, hw, path = searcher.search()
            return {
                "success": found,
                "hamming_weight": hw,
                "result_path": path,
                "steps": steps,
                "message": f"SHA-512 {steps}步搜索{'成功' if found else '未找到解'}"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    # RIPEMD-128专用方法     
    def _ripemd128_differential_search(self, params: Dict) -> Dict[str, Any]:
        """RIPEMD-128差分路径搜索 - 支持左右双分支CDF"""
        try:
            # 获取分支参数，默认为left
            branch = params.get("branch", "left")
            if branch not in ["left", "right"]:
                return {"success": False, "error": "branch参数必须是'left'或'right'"}
        
            steps = params.get("steps", 46)
        
            # 根据分支选择对应的CDF文件：r128_left.cdf 或 r128_right.cdf
            cdf_filename = f"r128_{branch}.cdf"
            cipher_path = params.get("cipher_path", f"./cipher/{cdf_filename}")
        
            # 检查文件是否存在
            if not os.path.exists(cipher_path):
               return {"success": False, "error": f"CDF文件不存在: {cipher_path}"}
        
            cipher_info, cipher, constraint_info, message_expand_info = parse_cipher_description_file(
                cipher_path, "diff_real", True
            )
            cipher_category, cipher_round_number, cipher_block_size = cipher_info
        
            from modules import main_hash
        
            # 结果文件加入分支标识避免覆盖
            result_file = search_res_path(f"{self.hash_name}_{branch}", "diff_real", True, steps)
            main_hash.do_cryptanalysis(cipher, self.hash_name, cipher_block_size, steps, 
                                   constraint_info, message_expand_info)
            
            return {
                "success": True,
                "branch": branch,
                "steps": steps,
                "result_file": result_file,
                "message": f"RIPEMD-128 {branch}分支 {steps}步差分路径搜索完成，结果保存至: {result_file}"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}


    # RIPEMD-160专用方法
    def _ripemd160_differential_search(self, params: Dict) -> Dict[str, Any]:
        """RIPEMD-160差分路径搜索"""
        try:
            from modules.ripemd160_search import RIPEMD160Search
            branch = params.get("branch", "left")
            bounds = params.get("bounds", 18 if branch == "left" else 22)
            searcher = RIPEMD160Search(branch=branch)
            found = searcher.search(5, bounds)
            return {
                "success": found,
                "steps": bounds,
                "result_path": f"./results/search_res/ripemd160_{branch}_s{bounds}_res.txt",
                "message": f"RIPEMD-160 {branch}分支{bounds}步搜索{'成功' if found else '未找到解'}"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}


# ================================================================================
# 安全性报告生成器 (v2.1 - 移除硬编码模板，采用自由叙述模式)
# ================================================================================

class SecurityReportGenerator:
    """
    安全性报告生成器：多结果文件联合分析版。

    关键修复：
    - 不再只读取第一个 result_file
    - 递归收集 result 中的 differentialResult / collisionResult / 任意嵌套结果文件
    - 算法名以结果文件画像为准，hash_name 只作为 fallback
    - 联合报告把 all_results 全部交给 AI
    """

    RESULT_PATH_FIELDS = {
        "result_file",
        "result_path",
        "output_file",
        "file",
        "path",
        "resolved_path",
    }

    def __init__(self):
        self.ai_available = AI_MODULE_AVAILABLE
        self.ai_verifier = None
        if self.ai_available:
            try:
                self.ai_verifier = AICollisionVerifier()
            except Exception as e:
                print(f"[!] AI验证器初始化失败: {e}")
                self.ai_available = False

    def generate_report(self, hash_name: str, operation: str, result: Dict) -> Dict[str, Any]:
        result = result or {}
        operation = operation or "unknown"
        items = self._collect_result_items(result)
        if len(items) > 1 or operation == "combined_analysis" or self._is_combined_result(result):
            return self._generate_combined_report(hash_name, operation, result)
        return self._generate_single_report(hash_name, operation, result)

    # ------------------------------------------------------------------
    # result collection
    # ------------------------------------------------------------------

    def _is_combined_result(self, result: Dict) -> bool:
        if not isinstance(result, dict):
            return False
        keys = {
            "differentialResult",
            "collisionResult",
            "differential_result",
            "collision_result",
            "searchResult",
            "verifyResult",
            "search_result",
            "verify_result",
        }
        if len([k for k in keys if k in result]) >= 2:
            return True
        return len(self._collect_result_items(result)) > 1

    def _collect_result_items(self, result: Dict) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        seen = set()

        def looks_like_result_path(value: Any) -> bool:
            if not isinstance(value, str):
                return False
            low = value.strip().lower().replace("\\", "/")
            if not low.endswith((".txt", ".log", ".out", ".res")):
                return False
            markers = ["result", "results/", "search_res", "collision_pairs", "collision", "verify", "_res", "sha256", "sha512", "ripemd"]
            return any(m in low for m in markers)

        def role_from_path(parts: List[str]) -> str:
            for part in parts:
                if part in {"differentialResult", "collisionResult", "differential_result", "collision_result", "searchResult", "verifyResult", "search_result", "verify_result"}:
                    return part
            joined = ".".join(parts).lower()
            if "collision" in joined or "verify" in joined:
                return "collisionResult"
            if "differential" in joined or "search" in joined:
                return "differentialResult"
            return "result"

        def visit(obj: Any, parts: List[str]):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    cur = parts + [str(k)]
                    if k in self.RESULT_PATH_FIELDS and looks_like_result_path(v):
                        norm = str(v).strip()
                        key = norm.replace("\\", "/").lower()
                        if key not in seen:
                            seen.add(key)
                            items.append({
                                "role": role_from_path(parts),
                                "source_path": ".".join(cur),
                                "field": k,
                                "result_file": norm,
                            })
                    visit(v, cur)
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    visit(v, parts + [str(i)])

        visit(result, ["result"])
        return items

    def _profile_result_item(self, item: Dict[str, Any], hash_name: str) -> Dict[str, Any]:
        result_file = item.get("result_file")
        profile = profile_result_file(
            result_file,
            hash_name=hash_name,
            total_rounds=self._get_total_rounds(hash_name),
        )
        return {
            "role": item.get("role", "result"),
            "source_path": item.get("source_path"),
            "result_file": result_file,
            "resolved_result_file": profile.get("resolved_path"),
            "file_read": profile.get("file_read", False),
            "error": profile.get("error"),
            "result_profile": profile.get("result_profile", {}),
            "constraint_profile": profile.get("constraint_profile", {}),
            "route_profile": profile.get("route_profile", {}),
            "collision_profile": profile.get("collision_profile", {}),
            "analysis_hints": profile.get("analysis_hints", {}),
            "result_excerpt": profile.get("result_excerpt", ""),
        }

    # ------------------------------------------------------------------
    # report generation
    # ------------------------------------------------------------------

    def _generate_combined_report(self, hash_name: str, operation: str, result: Dict) -> Dict[str, Any]:
        raw_items = self._collect_result_items(result)
        all_results = [self._profile_result_item(item, hash_name) for item in raw_items]
        effective_hash = self._choose_effective_hash(hash_name, *[x.get("result_profile", {}) for x in all_results])
        aggregate = self._build_aggregate(all_results)
        facts = {
            "hash_function": effective_hash,
            "analysis_mode": "combined_or_multi_result_analysis",
            "operation": "combined_analysis",
            "requested_hash_name": self._canonical_hash_name(hash_name),
            "result_count": len(all_results),
            "all_results": all_results,
            "aggregate": aggregate,
            "raw_result": result,
            "block_size": self._get_block_size(effective_hash),
            "total_rounds": self._get_total_rounds(effective_hash),
        }
        ai_analysis = self._call_ai_with_facts(facts)
        first = all_results[0] if all_results else {}
        return {
            "success": True,
            "report_type": self._combined_report_type(aggregate),
            "hash_function": effective_hash,
            "raw_data": result,
            "result_count": len(all_results),
            "all_results": all_results,
            "aggregate": aggregate,
            "ai_analysis": ai_analysis,
            "checklist": {
                "experiment_facts": "必须逐项覆盖 all_results",
                "algorithm_guard": "算法以结果文件画像为准，禁止误写为其他算法",
                "collision_validity": "优先依据 collision_profile.hash_equal / state_collision / verification_success",
                "security_assessment": "区分约化步实验结果与完整算法攻击",
                "complexity_guard": "HW/最优条件数只能作为路径 proxy，不能直接作为完整攻击复杂度",
            },
            "result_profile": first.get("result_profile", {}),
            "constraint_profile": first.get("constraint_profile", {}),
            "route_profile": first.get("route_profile", {}),
            "collision_profile": first.get("collision_profile", {}),
            "analysis_hints": first.get("analysis_hints", {}),
        }

    def _generate_single_report(self, hash_name: str, operation: str, result: Dict) -> Dict[str, Any]:
        raw_items = self._collect_result_items(result)
        if raw_items:
            item = self._profile_result_item(raw_items[0], hash_name)
        else:
            item = self._build_unread_inline_result(hash_name, operation, result)
        all_results = [item]
        effective_hash = self._choose_effective_hash(hash_name, item.get("result_profile", {}))
        aggregate = self._build_aggregate(all_results)
        result_type = item.get("result_profile", {}).get("result_type", "unknown")
        facts = {
            "hash_function": effective_hash,
            "analysis_mode": "single_result_analysis",
            "operation": operation,
            "requested_hash_name": self._canonical_hash_name(hash_name),
            "result_count": 1,
            "all_results": all_results,
            "aggregate": aggregate,
            "raw_result": result,
            "block_size": self._get_block_size(effective_hash),
            "total_rounds": self._get_total_rounds(effective_hash),
            "result_profile": item.get("result_profile", {}),
            "constraint_profile": item.get("constraint_profile", {}),
            "route_profile": item.get("route_profile", {}),
            "collision_profile": item.get("collision_profile", {}),
            "analysis_hints": item.get("analysis_hints", {}),
            "result_excerpt": item.get("result_excerpt", ""),
            "steps": item.get("result_profile", {}).get("steps"),
        }
        ai_analysis = self._call_ai_with_facts(facts)
        return {
            "success": True,
            "report_type": self._single_report_type(result_type, operation),
            "hash_function": effective_hash,
            "raw_data": result,
            "result_count": 1,
            "all_results": all_results,
            "aggregate": aggregate,
            "ai_analysis": ai_analysis,
            "checklist": {
                "experiment_facts": "必须基于 result_profile / constraint_profile / collision_profile",
                "algorithm_guard": "算法以结果文件画像为准，hash_name 只作为 fallback",
                "collision_validity": "优先依据 collision_profile.hash_equal / state_collision / verification_success",
                "security_assessment": "区分约化步结果与完整算法攻击",
                "complexity_guard": "HW/最优条件数不能直接等同于完整攻击复杂度",
            },
            "result_profile": item.get("result_profile", {}),
            "constraint_profile": item.get("constraint_profile", {}),
            "route_profile": item.get("route_profile", {}),
            "collision_profile": item.get("collision_profile", {}),
            "analysis_hints": item.get("analysis_hints", {}),
        }

    def _build_unread_inline_result(self, hash_name: str, operation: str, result: Dict) -> Dict[str, Any]:
        effective_hash = self._canonical_hash_name(hash_name)
        steps = result.get("steps") if isinstance(result, dict) else None
        result_type = "differential_path" if operation == "differential_search" else ("collision_verification" if operation in {"collision_analysis", "collision_verify"} else "unknown")
        total_rounds = self._get_total_rounds(effective_hash)
        rp = {
            "algorithm": effective_hash,
            "hash_function": effective_hash,
            "result_type": result_type,
            "branch": result.get("branch") if isinstance(result, dict) else None,
            "steps": steps,
            "total_rounds": total_rounds,
            "coverage_ratio_percent": round(steps / total_rounds * 100, 2) if steps and total_rounds else None,
            "start_step": result.get("start_step") if isinstance(result, dict) else None,
            "end_step": result.get("end_step") if isinstance(result, dict) else None,
            "message_boundary": result.get("message_boundary") if isinstance(result, dict) else None,
            "objective_name": self._infer_objective_name(result),
            "objective_value": self._infer_objective_value(result),
            "search_or_verify_time": None,
            "file_name": None,
            "block_size": self._get_block_size(effective_hash),
        }
        cp = {"assert_count": 0, "value_counts": {}, "zero_count": 0, "one_count": 0, "zero_ratio": None, "one_ratio": None, "prefix_counts": {}, "category_counts": {}, "step_constraint_counts": {}, "hotspot_steps": [], "dominant_prefix_steps": {}, "bit_width_hint": None, "sample_asserts": []}
        route = {"route_rows": 0, "zero_difference_rounds": 0, "nonzero_difference_rounds": 0, "first_nonzero_round": None, "last_nonzero_round": None, "max_difference_bit_weight": None, "sample_rounds": [], "tail_rounds": []}
        coll = {"collision_type": self._get_collision_type(effective_hash), "verification_success": bool(result.get("success")) if isinstance(result, dict) else False, "hash_equal": None, "first_hash": None, "second_hash": None, "is_free_start": False, "state_collision": None, "left_branch_equal": None, "right_branch_equal": None, "message_difference_profile": {}}
        hints = {"data_richness": "limited_or_unread_result", "complexity_status": "proxy_only_unless_attack_framework_available", "can_estimate_full_attack_complexity": False, "can_claim_collision_verification": False, "objective_interpretation": "No result file was read; do not infer complexity beyond raw payload fields.", "allowed_proxy_statement": "Only explicitly provided HW/condition values may be used as path-level proxy.", "missing_for_paper_level_complexity": ["differential characteristic probability", "uncontrolled condition probability", "message modification degrees of freedom", "starting point generation cost", "branch connection cost", "amortization strategy"]}
        return {"role": "inlineResult", "source_path": "result", "result_file": None, "resolved_result_file": None, "file_read": False, "error": "未在 result 中找到可读取的结果文件路径", "result_profile": rp, "constraint_profile": cp, "route_profile": route, "collision_profile": coll, "analysis_hints": hints, "result_excerpt": ""}

    # ------------------------------------------------------------------
    # AI / fallback
    # ------------------------------------------------------------------

    def _call_ai_with_facts(self, facts: Dict[str, Any]) -> str:
        if not self.ai_available or not self.ai_verifier:
            return self._fallback_text_report(facts)
        try:
            if hasattr(self.ai_verifier, "analyze_experiment_facts_freestyle"):
                return self.ai_verifier.analyze_experiment_facts_freestyle(facts)
            all_results = facts.get("all_results", [])
            first_type = all_results[0].get("result_profile", {}).get("result_type") if all_results else None
            if first_type in {"collision_verification", "collision_route"} and hasattr(self.ai_verifier, "analyze_collision_freestyle"):
                return self.ai_verifier.analyze_collision_freestyle(facts)
            if hasattr(self.ai_verifier, "analyze_differential_path_freestyle"):
                return self.ai_verifier.analyze_differential_path_freestyle(facts)
            if hasattr(self.ai_verifier, "call_ai"):
                return self.ai_verifier.call_ai(json.dumps(facts, ensure_ascii=False, indent=2))
        except Exception as e:
            return f"[AI分析失败] {str(e)}\n\n{self._fallback_text_report(facts)}"
        return self._fallback_text_report(facts)

    def _fallback_text_report(self, facts: Dict[str, Any]) -> str:
        hash_function = facts.get("hash_function", "UNKNOWN")
        all_results = facts.get("all_results", [])
        aggregate = facts.get("aggregate", {})
        lines = [
            "### 实验事实摘要",
            f"- 哈希函数: {hash_function}",
            f"- 结果文件数量: {len(all_results)}",
            f"- 包含差分路径: {aggregate.get('has_differential_path')}",
            f"- 包含碰撞路线: {aggregate.get('has_collision_route')}",
            f"- 包含碰撞验证: {aggregate.get('has_collision_verification')}",
            "",
        ]
        for i, item in enumerate(all_results, 1):
            rp = item.get("result_profile", {})
            cp = item.get("constraint_profile", {})
            coll = item.get("collision_profile", {})
            lines.extend([
                f"### 结果 {i}: {item.get('role')}",
                f"- 文件读取成功: {item.get('file_read')}",
                f"- 文件: {item.get('result_file')}",
                f"- 解析算法: {rp.get('algorithm')}",
                f"- 结果类型: {rp.get('result_type')}",
                f"- 步数: {rp.get('steps')}/{rp.get('total_rounds')}",
                f"- 目标值: {rp.get('objective_name')}={rp.get('objective_value')}",
                f"- ASSERT 数量: {cp.get('assert_count')}",
                f"- 验证成功: {coll.get('verification_success')}",
                f"- 输出相等: {coll.get('hash_equal')}",
                f"- 状态碰撞: {coll.get('state_collision')}",
                "",
            ])
        lines.extend([
            "### 复杂度边界",
            "HW 或最优条件数只能作为路径层面的 proxy，不能直接写成完整攻击复杂度。",
            "若缺少 differential characteristic probability、uncontrolled condition probability、message modification degrees of freedom、starting point generation cost、branch connection cost 和 amortization strategy，则不能给出论文级完整攻击复杂度。",
            "",
            "### 完整算法安全性边界",
            "当前结果应表述为约化步差分路径、碰撞路线或碰撞验证事实，不能夸大为完整算法已被攻破。",
        ])
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # metadata helpers
    # ------------------------------------------------------------------

    def _build_aggregate(self, all_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        algorithms_seen: List[str] = []
        steps_seen: List[int] = []
        coverages: List[float] = []
        has_path = has_route = has_verify = can_claim = False
        for item in all_results:
            rp = item.get("result_profile", {}) or {}
            coll = item.get("collision_profile", {}) or {}
            hints = item.get("analysis_hints", {}) or {}
            alg = rp.get("algorithm")
            if alg and alg != "UNKNOWN" and alg not in algorithms_seen:
                algorithms_seen.append(alg)
            steps = rp.get("steps")
            if steps is not None and steps not in steps_seen:
                steps_seen.append(steps)
            coverage = rp.get("coverage_ratio_percent")
            if isinstance(coverage, (int, float)):
                coverages.append(float(coverage))
            t = rp.get("result_type")
            has_path = has_path or t == "differential_path"
            has_route = has_route or t == "collision_route"
            has_verify = has_verify or t == "collision_verification"
            can_claim = can_claim or bool(hints.get("can_claim_collision_verification")) or bool(coll.get("verification_success") and (coll.get("hash_equal") is True or coll.get("state_collision") is True))
        return {
            "has_differential_path": has_path,
            "has_collision_route": has_route,
            "has_collision_verification": has_verify,
            "can_claim_collision_verification": can_claim,
            "algorithms_seen": algorithms_seen,
            "steps_seen": sorted(steps_seen),
            "max_coverage_ratio_percent": max(coverages) if coverages else None,
        }

    def _combined_report_type(self, aggregate: Dict[str, Any]) -> str:
        parts = []
        if aggregate.get("has_differential_path"):
            parts.append("差分路径搜索")
        if aggregate.get("has_collision_route"):
            parts.append("碰撞路线")
        if aggregate.get("has_collision_verification"):
            parts.append("碰撞验证")
        return "联合安全性分析报告" + ("：" + " + ".join(parts) if parts else "")

    def _single_report_type(self, result_type: str, operation: str) -> str:
        if result_type == "differential_path":
            return "差分路径安全性分析报告"
        if result_type == "collision_route":
            return "碰撞路线安全性分析报告"
        if result_type == "collision_verification":
            return "碰撞验证安全性分析报告"
        if operation == "differential_search":
            return "差分路径安全性分析报告"
        if operation == "collision_analysis":
            return "碰撞验证安全性分析报告"
        return "安全性分析报告"

    def _choose_effective_hash(self, requested_hash: str, *profiles: Dict[str, Any]) -> str:
        seen: List[str] = []
        for profile in profiles:
            if not isinstance(profile, dict):
                continue
            alg = self._canonical_hash_name(profile.get("algorithm") or profile.get("hash_function"))
            if alg != "UNKNOWN" and alg not in seen:
                seen.append(alg)
        if len(seen) == 1:
            return seen[0]
        if len(seen) > 1:
            return " / ".join(seen)
        return self._canonical_hash_name(requested_hash)

    def _canonical_hash_name(self, hash_name: Optional[str]) -> str:
        if not hash_name:
            return "UNKNOWN"
        key = str(hash_name).strip().lower().replace("_", "").replace("-", "").replace(" ", "")
        return {"sha256": "SHA-256", "sha512": "SHA-512", "ripemd128": "RIPEMD-128", "rmd128": "RIPEMD-128", "ripemd160": "RIPEMD-160", "rmd160": "RIPEMD-160"}.get(key, str(hash_name).strip().upper())

    def _hash_key(self, hash_name: str) -> str:
        return self._canonical_hash_name(hash_name).lower().replace("-", "")

    def _get_total_rounds(self, hash_name: str) -> int:
        return {"SHA-256": 64, "SHA-512": 80, "RIPEMD-128": 64, "RIPEMD-160": 80}.get(self._canonical_hash_name(hash_name), 64)

    def _get_block_size(self, hash_name: str) -> int:
        return {"SHA-256": 256, "SHA-512": 512, "RIPEMD-128": 128, "RIPEMD-160": 160}.get(self._canonical_hash_name(hash_name), 256)

    def _get_collision_type(self, hash_name: str) -> str:
        return {
            "SHA-256": "约化步压缩函数碰撞验证",
            "SHA-512": "约化步自由起始碰撞验证",
            "RIPEMD-128": "约化步消息碰撞对验证",
            "RIPEMD-160": "单分支差分路径搜索",
        }.get(self._canonical_hash_name(hash_name), "未知碰撞/路径类型")

    def _infer_objective_name(self, result: Dict[str, Any]) -> Optional[str]:
        if not isinstance(result, dict):
            return None
        if "condition_count" in result:
            return "最优条件数"
        if "metric_name" in result:
            return result.get("metric_name")
        if "hamming_weight" in result:
            return "汉明权重"
        if "hw" in result:
            return "HW"
        return None

    def _infer_objective_value(self, result: Dict[str, Any]) -> Optional[Any]:
        if not isinstance(result, dict):
            return None
        for key in ("condition_count", "metric_value", "hamming_weight", "hw"):
            if key in result:
                try:
                    return int(result[key])
                except Exception:
                    return result[key]
        return None


# ================================================================================
# API接口函数（供Web UI调用）
# ================================================================================

def api_get_supported_hashes() -> Dict[str, Any]:
    """API: 获取支持的哈希函数列表"""
    return {
        "success": True,
        "full_support": FULL_SUPPORT_HASHES,
        "cdf_only": CDF_ONLY_HASHES
    }


def api_get_hash_features(hash_name: str) -> Dict[str, Any]:
    """API: 获取哈希函数支持的功能"""
    features = get_hash_features(hash_name)
    return {
        "success": len(features) > 0,
        "hash_name": hash_name,
        "features": features
    }


def api_analyze(hash_name: str, operation: str, params: Dict = None) -> Dict[str, Any]:
    """API: 执行分析操作"""
    try:
        analyzer = HashFunctionAnalyzer(hash_name)
        result = analyzer.analyze(operation, params or {})
        return result
    except Exception as e:
        return {"success": False, "error": str(e)}


def api_generate_report(hash_name: str, operation: str, result: Dict) -> Dict[str, Any]:
    """API: 生成安全性报告"""
    try:
        generator = SecurityReportGenerator()
        report = generator.generate_report(hash_name, operation, result)
        return report
    except Exception as e:
        return {"success": False, "error": str(e)}


def api_check_ai_status() -> Dict[str, Any]:
    """API: 检查AI服务状态"""
    if not AI_MODULE_AVAILABLE:
        return {
            "available": False,
            "message": "AI模块未加载"
        }
    
    config = get_ai_config()
    available, message = check_ai_service_available(config['api_url'])
    
    return {
        "available": available,
        "message": message,
        "config": {
            "model": config['model'],
            "api_url": config['api_url']
        }
    }


# ================================================================================
# 命令行交互界面
# ================================================================================

def print_main_menu():
    """打印主菜单"""
    print("\n" + "="*70)
    print("  MD结构哈希函数自动化分析平台 v2.2")
    print("="*70)
    print("\n请选择要分析的哈希函数:")
    print("\n【完整功能支持】")
    print("  [1] SHA-256    - 支持31/37步差分搜索、37步碰撞/局部碰撞、CDF搜索")
    print("  [2] SHA-512    - 支持28/31步差分搜索、碰撞验证")
    print("  [3] RIPEMD-128 - 支持差分搜索、46步碰撞构造")
    print("  [4] RIPEMD-160 - 支持左右分支差分搜索")
    print("\n【CDF模式支持】")
    print("  [5] SHA-0      - 仅CDF文件搜索")
    print("  [6] SHA-1      - 仅CDF文件搜索")
    print("  [7] SM3        - 仅CDF文件搜索")
    print("  [8] HAS-160    - 仅CDF文件搜索")
    print("\n  [0] 退出程序")

 
def select_operation_menu(hash_name: str, features: List[str]):
    """选择操作菜单（动态编号版）"""
    print(f"\n" + "="*70)
    print(f"  {hash_name.upper()} - 选择分析操作")
    print("="*70)
    
    print("\n可用操作:")
    
    operation_info = {
        "differential_search": ("差分路径搜索", "使用STP求解器搜索差分路径；SHA-256输出最优条件数"),
        "collision_analysis": ("碰撞分析", "执行碰撞验证或局部碰撞搜索"),
        "cdf_search": ("CDF文件搜索", "通过CDF描述文件进行通用搜索")
    }
    
    available_ops = []
    num = 1
    for feature in features:
        if feature in operation_info:
            name, desc = operation_info[feature]
            print(f"  [{num}] {name:<12} - {desc}")
            available_ops.append((str(num), feature))
            num += 1
    
    print("  [0] 返回主菜单")
    
    choice = input("\n请选择操作: ").strip()
    
    for num_str, feature in available_ops:
        if choice == num_str:
            return feature
    
    if choice == "0":
        return None
    
    print("[!] 无效选择")
    return None


def configure_params(hash_name: str, operation: str) -> Dict:
    """配置操作参数"""
    params = {}
    
    if operation == "differential_search":
        if hash_name == "sha256":
            steps = input("请输入步数 (31/37) [默认31]: ").strip()
            params["steps"] = int(steps) if steps.isdigit() else 31
        elif hash_name == "sha512":
            steps = input("请输入步数 (28/31) [默认28]: ").strip()
            params["steps"] = int(steps) if steps.isdigit() else 28
        elif hash_name == "ripemd128":
            print("\n选择分支:")
            print("  [1] 左分支 (Left)  - r128_left.cdf")
            print("  [2] 右分支 (Right) - r128_right.cdf")
            branch = input("请选择 [1/2，默认1]: ").strip()
            params["branch"] = "right" if branch == "2" else "left"
            steps = input("请输入步数 (如40/46/48等) [默认46]: ").strip()
            params["steps"] = int(steps) if steps.isdigit() else 46
        elif hash_name == "ripemd160":
            print("\n选择分支:")
            print("  [1] 左分支 (Left)")
            print("  [2] 右分支 (Right)")
            branch = input("请选择 [1/2，默认1]: ").strip()
            params["branch"] = "left" if branch != "2" else "right"
            bounds = input("请输入搜索轮数 [默认18]: ").strip()
            params["bounds"] = int(bounds) if bounds.isdigit() else 18
    
    elif operation == "collision_analysis":
        if hash_name == "sha256":
            # SHA-256: 固定执行37步压缩函数碰撞验证，不询问步数
            params["steps"] = 37
            params["attack_step"] = 37
            print("将执行 SHA-256 37步压缩函数碰撞验证")
        elif hash_name == "sha512":
            # SHA-512: 固定执行28步碰撞验证，不询问步数
            params["steps"] = 28
            print("将执行 SHA-512 28步自由起始碰撞验证")
        elif hash_name == "ripemd128":
            # RIPEMD-128: 保持46步碰撞构造
            params["steps"] = 46
            print("将执行 RIPEMD-128 46步消息碰撞构造")
    
    elif operation == "cdf_search":
        steps = input("请输入搜索步数: ").strip()
        params["steps"] = int(steps) if steps.isdigit() else 10
    
    return params


def handle_ai_report(hash_name: str, operation: str, result: Dict):
    """处理AI报告生成"""
    if not AI_MODULE_AVAILABLE:
        print("\n[!] AI模块不可用，跳过AI报告生成")
        return
    
    print("\n" + "="*70)
    print("  AI安全性分析报告")
    print("="*70)
    
    try:
        generator = SecurityReportGenerator()
        report = generator.generate_report(hash_name, operation, result)
        
        if report.get("success"):
            print("\n[+] AI报告生成成功")
            print(f"\n报告类型: {report.get('report_type')}")
            print(f"哈希函数: {report.get('hash_function')}")
            
            if "ai_analysis" in report:
                print(f"\nAI分析:\n{report['ai_analysis']}")
            
            # 保存报告
            report_file = f"./results/{hash_name}_{operation}_report.json"
            with open(report_file, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"\n[+] 报告已保存至: {report_file}")
        else:
            print(f"\n[!] 报告生成失败: {report.get('error')}")
    
    except Exception as e:
        print(f"\n[!] AI报告生成出错: {str(e)}")


def interactive_mode():
    """交互式命令行模式"""
    initialize_platform()
    
    while True:
        print_main_menu()
        choice = input("\n请选择哈希函数(0-8): ").strip()
        
        if choice == "0":
            print("\n感谢使用，再见！")
            break
        
        hash_map = {
            "1": "sha256",
            "2": "sha512",
            "3": "ripemd128",
            "4": "ripemd160",
            "5": "sha0",
            "6": "sha1",
            "7": "sm3",
            "8": "has160"
        }
        
        if choice not in hash_map:
            print("\n[!] 无效选择，请重新输入")
            continue
        
        hash_name = hash_map[choice]
        features = get_hash_features(hash_name)
        
        if not features:
            print(f"\n[!] {hash_name.upper()} 暂不支持任何操作")
            continue
        
        # 选择操作
        operation = select_operation_menu(hash_name, features)
        if operation is None:
            continue
        
        # 配置参数
        params = configure_params(hash_name, operation)
        
        # 执行分析
        print(f"\n[*] 正在执行 {hash_name.upper()} {operation}...")
        print("-" * 70)
        
        result = api_analyze(hash_name, operation, params)
        
        print("-" * 70)
        
        if result.get("success"):
            print(f"\n[+] 分析成功!")
            if "metric_name" in result and "metric_value" in result:
                print(f"    {result['metric_name']}: {result['metric_value']}")
            elif "condition_count" in result:
                print(f"    最优条件数: {result['condition_count']}")
            elif "hamming_weight" in result:
                print(f"    汉明权重: {result['hamming_weight']}")
            if "message" in result:
                print(f"    {result['message']}")
            
            # 询问是否生成AI报告
            if AI_MODULE_AVAILABLE:
                gen_report = input("\n是否生成AI安全性报告? (y/n) [默认y]: ").strip().lower()
                if gen_report != "n":
                    handle_ai_report(hash_name, operation, result)
        else:
            print(f"\n[!] 分析失败: {result.get('error', '未知错误')}")
        
        input("\n按回车键继续...")


# ================================================================================
# 主入口
# ================================================================================

if __name__ == "__main__":
    # 检查命令行参数
    if len(sys.argv) > 1 and sys.argv[1] == "--api":
        # API模式 - 读取JSON输入
        request = json.loads(sys.stdin.read())
        action = request.get("action")
        
        if action == "get_hashes":
            print(json.dumps(api_get_supported_hashes()))
        elif action == "get_features":
            print(json.dumps(api_get_hash_features(request.get("hash_name"))))
        elif action == "analyze":
            result = api_analyze(
                request.get("hash_name"),
                request.get("operation"),
                request.get("params", {})
            )
            print(json.dumps(result))
        elif action == "generate_report":
            result = api_generate_report(
                request.get("hash_name"),
                request.get("operation"),
                request.get("result", {})
            )
            print(json.dumps(result))
        elif action == "check_ai":
            print(json.dumps(api_check_ai_status()))
        else:
            print(json.dumps({"success": False, "error": "未知操作"}))
    else:
        # 交互式模式
        interactive_mode()
