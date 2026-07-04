#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
MD结构哈希函数自动化分析平台
================================================================================
功能: 提供RESTful API接口供前端调用

================================================================================
"""

import sys
import os
import re
import fnmatch
from urllib.parse import unquote

# 添加backend到Python路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 设置项目根目录（platform目录）
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)
CONFIG_PATH = os.path.join(BASE_DIR, 'config.ini')

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import json
import configparser

# 读取配置
config = configparser.ConfigParser()
config.read(CONFIG_PATH, encoding='utf-8')

# 验证读取成功；缺失时自动写入默认配置，避免后端未启动导致前端 Failed to fetch。
if not config.sections():
    config['system level'] = {'system': 'windows' if sys.platform.startswith('win') else 'linux'}
    config['solver path'] = {'stp_cmd': './bin/stp.exe' if sys.platform.startswith('win') else './bin/stp'}
    config['log file path'] = {'result_folder': './results/search_res/'}
    config['collision path'] = {'collision_folder': './results/collision_pairs/'}
    with open(CONFIG_PATH, 'w', encoding='utf-8') as f:
        config.write(f)

system = config.get('system level', 'system', fallback='linux')
print(f"系统类型: {system}")

# 导入主模块的API函数
from main import (
    initialize_platform,
    api_get_supported_hashes,
    api_get_hash_features,
    api_analyze,
    api_generate_report,
    api_check_ai_status
)

# 导入AI模块（用于新功能）
try:
    from ai.ai_verifier import (
        SATFailureDiagnoser, 
        DifferentialPathExplainer,
        ai_diagnose_sat_failure,
        ai_explain_differential_path
    )
    AI_ADVANCED_AVAILABLE = True
except ImportError as e:
    AI_ADVANCED_AVAILABLE = False
    print(f"[!] 警告: 高级AI功能未加载: {str(e)}")

# 创建Flask应用
app = Flask(__name__)

# 允许跨域访问（前端可以调用）。默认允许所有来源；生产环境可设置 CORS_ORIGINS="https://your-domain"。
cors_origins = os.getenv('CORS_ORIGINS', '*')
origins = '*' if cors_origins.strip() == '*' else [item.strip() for item in cors_origins.split(',') if item.strip()]
CORS(app, resources={
    r"/api/*": {
        "origins": origins,
        "methods": ["GET", "POST", "OPTIONS"],
        "allow_headers": ["Content-Type"]
    }
})

# 初始化平台
print("[*] 正在初始化平台...")
initialize_platform()
print("[+] 平台初始化完成")


# ================================================================================
# 可用的correct验证配置
# ================================================================================

# 根据实际的correct模型文件配置
AVAILABLE_CORRECT_MODELS = {
    'sha256': [31],        # 只有31步有correct_dc_model_31_256.py
    'sha512': [28, 31],    # 有correct_dc_model_28_512.py和correct_dc_model_31_512.py
}


def is_correct_available(hash_name: str, steps: int) -> bool:
    """检查指定哈希函数和步数是否有可用的correct模型"""
    hash_key = hash_name.lower()
    if hash_key not in AVAILABLE_CORRECT_MODELS:
        return False
    return steps in AVAILABLE_CORRECT_MODELS[hash_key]


def get_available_correct_steps(hash_name: str) -> list:
    """获取指定哈希函数支持correct验证的所有步数"""
    return AVAILABLE_CORRECT_MODELS.get(hash_name.lower(), [])


# ================================================================================
# API路由定义
# ================================================================================

@app.route('/api/hashes', methods=['GET'])
def get_hashes():
    """
    获取支持的哈希函数列表
    
    返回:
    {
        "success": true,
        "full_support": {...},
        "cdf_only": {...}
    }
    """
    return jsonify(api_get_supported_hashes())


@app.route('/api/features/<hash_name>', methods=['GET'])
def get_features(hash_name):
    """
    获取指定哈希函数支持的功能
    
    参数: hash_name - 哈希函数名称 (如 'sha256', 'sha512')
    
    返回:
    {
        "success": true/false,
        "hash_name": "sha256",
        "features": ["differential_search", "collision_verify", ...],
        "correct_steps": [31]  # 支持correct验证的步数
    }
    """
    result = api_get_hash_features(hash_name)
    # 添加correct验证支持的步数信息
    if result.get('success'):
        result['correct_steps'] = get_available_correct_steps(hash_name)
    return jsonify(result)


@app.route('/api/analyze', methods=['POST'])
def analyze():
    """
    执行分析操作
    
    请求体:
    {
        "hash_name": "sha256",
        "operation": "differential_search",
        "params": {"steps": 31}
    }
    
    返回:
    {
        "success": true/false,
        "hamming_weight": 52,
        "result_path": "...",
        "message": "..."
    }
    
    支持的operation:
    - differential_search: 差分路径搜索
    - collision_verify: 碰撞验证 (映射到 collision_analysis)
    - correctness_verify: 正确性验证 (仅特定步数支持)
    - cdf_search: CDF文件搜索
    """
    data = request.json
    
    if not data:
        return jsonify({"success": False, "error": "请求体不能为空"})
    
    hash_name = data.get('hash_name')
    operation = data.get('operation')
    params = data.get('params', {})
    
    if not hash_name or not operation:
        return jsonify({"success": False, "error": "缺少必要参数: hash_name, operation"})
    
    # 操作类型名称映射（前端->后端）
    operation_mapping = {
        'collision_verify': 'collision_analysis',  # 前端用collision_verify，后端用collision_analysis
        'correctness_verify': 'correctness_verify',  # 需要特殊处理
        'differential_search': 'differential_search',
        'cdf_search': 'cdf_search'
    }
    
    # 转换操作类型
    mapped_operation = operation_mapping.get(operation, operation)

    # 科学严谨性保护：SHA-256 36步差分路径搜索当前未集成可核验模型，拒绝执行。
    if hash_name.lower() in {"sha256", "sha-256"} and mapped_operation == "differential_search":
        try:
            requested_steps = int(params.get("steps", 31))
        except Exception:
            requested_steps = 31
        if requested_steps == 36:
            return jsonify({
                "success": False,
                "error": "SHA-256 36步差分路径搜索已禁用：当前平台只保留31步和37步搜索，避免输出无法与文献严格对照的36步最优条件数。",
                "supported_steps": [31, 37]
            })
    
    # 处理correctness_verify（直接运行correct模型）
    if operation == 'correctness_verify':
        return jsonify(handle_correctness_verify(hash_name, params))
    
    # 检查CDF搜索权限
    if mapped_operation == "cdf_search":
        from main import FULL_SUPPORT_HASHES
        hash_key = hash_name.lower()
        if hash_key in FULL_SUPPORT_HASHES:
            if "cdf_search" not in FULL_SUPPORT_HASHES[hash_key]["features"]:
                return jsonify({
                    "success": False, 
                    "error": f"{hash_name.upper()} 不支持CDF文件搜索"
                })
    
    result = api_analyze(hash_name, mapped_operation, params)
    return jsonify(result)


def handle_correctness_verify(hash_name: str, params: dict):
    """
    处理correctness_verify操作 - 直接运行correct模型
    仅支持特定步数（根据可用的correct模型文件）
    """
    try:
        steps = params.get('steps', 31)
        hash_key = hash_name.lower()
        
        # 检查是否有可用的correct模型
        if not is_correct_available(hash_name, steps):
            available = get_available_correct_steps(hash_name)
            available_str = '/'.join(map(str, available)) if available else '无'
            return {
                "success": False, 
                "error": f"{hash_name.upper()} {steps}步不支持correct验证。可用步数: {available_str}"
            }
        
        if hash_key == 'sha256':
            from modules.sha256_search import SHA256Search
            searcher = SHA256Search(steps=steps)
            searcher.run_correct_only()
            return {
                "success": True,
                "message": f"SHA-256 {steps}步correct验证完成",
                "steps": steps
            }
        
        elif hash_key == 'sha512':
            from modules.sha512_search import SHA512Search
            searcher = SHA512Search(steps=steps)
            searcher.run_correct_only()
            return {
                "success": True,
                "message": f"SHA-512 {steps}步correct验证完成",
                "steps": steps
            }
        
        else:
            return {"success": False, "error": f"{hash_name} 不支持correct验证"}
    
    except Exception as e:
        return {"success": False, "error": f"correct验证失败: {str(e)}"}


@app.route('/api/report', methods=['POST'])
def generate_report():
    """
    生成安全性报告。

    支持：
    - 旧前端单 result_file
    - differentialResult + collisionResult 联合报告
    - 新旧 operation 名称映射
    """
    data = request.json

    if not data:
        return jsonify({"success": False, "error": "请求体不能为空"})

    hash_name = data.get('hash_name')
    operation = data.get('operation')
    result = data.get('result', {})

    if not hash_name or not operation:
        return jsonify({"success": False, "error": "缺少必要参数"})

    operation_mapping = {
        "collision_verify": "collision_analysis",
        "correctness_verify": "differential_search",
        "differential_search": "differential_search",
        "cdf_search": "differential_search",

        "combined_analysis": "combined_analysis",
        "differential_and_collision": "combined_analysis",
        "search_and_verify": "combined_analysis",
        "differential_search_with_collision_verify": "combined_analysis",
        "collision_search_and_verify": "combined_analysis",
    }

    mapped_operation = operation_mapping.get(operation, operation)

    # 不要简化 result；保留原始 result 给 main.py 递归收集所有结果文件。
    report = api_generate_report(hash_name, mapped_operation, result)
    return jsonify(report)


@app.route('/api/ai-status', methods=['GET'])
def ai_status():
    """
    检查AI服务状态
    
    返回:
    {
        "available": true/false,
        "message": "AI服务正常运行",
        "config": {
            "model": "deepseek-r1:1.5b",
            "api_url": "http://localhost:11434/api/generate"
        }
    }
    """
    return jsonify(api_check_ai_status())


# ================================================================================
# 新增API (v2.1)
# ================================================================================

@app.route('/api/diagnose', methods=['POST'])
def diagnose_sat_failure():
    """
    SAT求解失败诊断API (v2.1新增)
    """
    if not AI_ADVANCED_AVAILABLE:
        return jsonify({"success": False, "error": "高级AI功能不可用"})
    
    data = request.json
    
    if not data:
        return jsonify({"success": False, "error": "请求体不能为空"})
    
    log_content = data.get('log_content', '')
    hash_name = data.get('hash_name', 'sha256')
    steps = data.get('steps', 31)
    
    if not log_content:
        return jsonify({"success": False, "error": "缺少log_content参数"})
    
    result = ai_diagnose_sat_failure(log_content, hash_name, steps)
    return jsonify(result)


@app.route('/api/explain', methods=['POST'])
def explain_differential_path():
    """
    差分路径解释API (v2.1新增)
    """
    if not AI_ADVANCED_AVAILABLE:
        return jsonify({"success": False, "error": "高级AI功能不可用"})
    
    data = request.json
    
    if not data:
        return jsonify({"success": False, "error": "请求体不能为空"})
    
    hash_name = data.get('hash_name', 'sha256')
    
    # 支持从文件解析
    if 'result_file' in data:
        explainer = DifferentialPathExplainer()
        result = explainer.explain_from_file(data['result_file'], hash_name)
        return jsonify(result)
    
    # 支持直接传入路径数据
    path_data = data.get('path_data', {})
    
    if not path_data:
        return jsonify({"success": False, "error": "缺少path_data或result_file参数"})
    
    result = ai_explain_differential_path(path_data, hash_name)
    return jsonify(result)


@app.route('/api/ai/analyze-freestyle', methods=['POST'])
def ai_analyze_freestyle():
    """
    AI自由叙述分析API (v2.1新增)
    """
    try:
        from ai.ai_verifier import AICollisionVerifier
    except ImportError:
        return jsonify({"success": False, "error": "AI模块不可用"})
    
    data = request.json
    
    if not data:
        return jsonify({"success": False, "error": "请求体不能为空"})
    
    hash_name = data.get('hash_name', 'sha256')
    analysis_type = data.get('analysis_type', 'differential_path')
    
    verifier = AICollisionVerifier()
    
    if analysis_type == 'differential_path':
        facts = {
            "hash_function": hash_name.upper(),
            "steps": data.get('steps', 31),
            "total_rounds": 64 if '256' in hash_name else 80,
            "hamming_weight": data.get('hamming_weight'),
            "block_size": 256 if '256' in hash_name else 512
        }
        ai_response = verifier.analyze_differential_path_freestyle(facts)
        return jsonify({"success": True, "ai_analysis": ai_response})
    
    elif analysis_type == 'local_collision':
        facts = {
            "hash_function": hash_name.upper(),
            "attack_step": data.get('attack_step', 37),
            "patterns_found": data.get('patterns_found', 0),
            "patterns": data.get('patterns', [])
        }
        ai_response = verifier.analyze_local_collision_freestyle(facts)
        return jsonify({"success": True, "ai_analysis": ai_response})
    
    else:
        return jsonify({"success": False, "error": f"不支持的analysis_type: {analysis_type}"})


@app.route('/api/health', methods=['GET'])
def health_check():
    """健康检查接口"""
    return jsonify({
        "status": "ok", 
        "service": "hash-analysis-platform",
        "version": "2.2-fixed",
        "features": {
            "basic_analysis": True,
            "ai_analysis": AI_ADVANCED_AVAILABLE,
            "sat_diagnosis": AI_ADVANCED_AVAILABLE,
            "path_explanation": AI_ADVANCED_AVAILABLE,
            "file_service": True
        },
        "correct_models": AVAILABLE_CORRECT_MODELS
    })


# ================================================================================
# 文件服务API (v2.2新增)
# ================================================================================

@app.route('/api/file', methods=['GET'])
def get_file():
    """
    获取结果文件内容或下载结果文件。

    参数:
    - path: 前端收到的 result_path / result_file
    - download=1: 作为附件下载；不传时在浏览器中预览

    这个接口会对相对路径、Windows/Unix 分隔符、以及 RIPEMD/SHA512 这类动态结果文件名做兼容解析。
    """
    file_path = request.args.get('path', '')
    if not file_path:
        return jsonify({"success": False, "error": "缺少path参数"}), 400

    resolved_path, debug_info = resolve_result_file_path(file_path)
    if not resolved_path:
        return jsonify({
            "success": False,
            "error": "文件不存在",
            "requested_path": file_path,
            "base_dir": BASE_DIR,
            "searched": debug_info[:20]
        }), 404

    as_download = request.args.get('download', '').lower() in ('1', 'true', 'yes')
    try:
        is_text_file = resolved_path.lower().endswith(('.txt', '.log', '.cvc', '.stp', '.out', '.json', '.csv'))
        response = send_file(
            resolved_path,
            as_attachment=as_download,
            download_name=os.path.basename(resolved_path),
            mimetype='text/plain; charset=utf-8' if is_text_file else None,
            max_age=0
        )
        if is_text_file:
            response.headers['Content-Type'] = 'text/plain; charset=utf-8'
        return response
    except Exception as e:
        return jsonify({"success": False, "error": f"读取文件失败: {str(e)}"}), 500


def get_allowed_file_dirs():
    """返回允许浏览/下载的结果目录，避免任意文件读取。"""
    dirs = [
        os.path.join(BASE_DIR, "results"),
        os.path.join(BASE_DIR, "results", "search_res"),
        os.path.join(BASE_DIR, "results", "collision_pairs"),
        os.path.join(BASE_DIR, "SAT_tmp"),
        os.path.join(BASE_DIR, "search_res"),
        os.path.join(BASE_DIR, "collision_pairs"),
    ]

    # 加入 config.ini 中配置的结果目录
    config_dir_options = [
        ('log file path', 'result_folder'),
        ('collision path', 'collision_folder'),
    ]
    for section, option in config_dir_options:
        if config.has_option(section, option):
            dirs.append(config.get(section, option))
            dirs.append(os.path.join(BASE_DIR, config.get(section, option)))

    # 一些局部碰撞搜索会生成类似 37result/ 的目录
    try:
        for name in os.listdir(BASE_DIR):
            full = os.path.join(BASE_DIR, name)
            if os.path.isdir(full) and name.lower().endswith('result'):
                dirs.append(full)
    except Exception:
        pass

    normalized = []
    for item in dirs:
        if not item:
            continue
        path = normalize_path(item)
        if not os.path.isabs(path):
            path = os.path.join(BASE_DIR, path)
        abs_path = os.path.abspath(path)
        if abs_path not in normalized:
            normalized.append(abs_path)
    return normalized


def normalize_path(path: str) -> str:
    """统一处理 URL 解码、引号、Windows/Unix 路径分隔符。

    注意：Windows 下 os.sep 是反斜杠。不能把 os.sep 直接作为 re.sub 的替换字符串，
    否则会触发 re.error: bad escape (end of pattern)。
    """
    path = unquote(str(path or '')).strip().strip('"').strip("'")

    # 先统一成当前系统的路径分隔符
    path = path.replace(chr(92), os.sep).replace('/', os.sep)

    # 不用 re.sub，避免 Windows 反斜杠在正则替换字符串中被当成转义符
    double_sep = os.sep + os.sep
    while double_sep in path:
        path = path.replace(double_sep, os.sep)

    return path

def is_path_allowed(abs_path: str, allowed_dirs=None) -> bool:
    """确认目标文件位于允许目录下。"""
    allowed_dirs = allowed_dirs or get_allowed_file_dirs()
    abs_path = os.path.abspath(abs_path)
    for base in allowed_dirs:
        try:
            if os.path.commonpath([abs_path, base]) == base:
                return True
        except ValueError:
            # Windows 不同盘符会触发 ValueError
            continue
    return False


def iter_direct_candidate_paths(clean_path: str):
    """生成直接候选路径。"""
    yield clean_path

    if not os.path.isabs(clean_path):
        yield os.path.join(BASE_DIR, clean_path)

    stripped = clean_path.lstrip('.' + os.sep).lstrip(os.sep)
    if stripped:
        yield os.path.join(BASE_DIR, stripped)

    # 如果传入的是包含项目目录前缀的长路径，截取常见结果目录之后的部分再拼回 BASE_DIR
    normalized_for_search = clean_path.replace(chr(92), '/').replace(os.sep, '/')
    lowered = normalized_for_search.lower()
    for marker in ['results/', 'sat_tmp/', 'search_res/', 'collision_pairs/']:
        idx = lowered.find(marker)
        if idx >= 0:
            suffix = normalized_for_search[idx:].replace('/', os.sep)
            yield os.path.join(BASE_DIR, suffix)
            if marker in ('search_res/', 'collision_pairs/'):
                yield os.path.join(BASE_DIR, 'results', suffix)


def build_filename_patterns(filename: str):
    """为动态结果文件生成兜底匹配模式。"""
    patterns = [filename]

    if filename.endswith('_res.txt'):
        prefix = filename[:-len('_res.txt')]
        # 兼容 ripemd160_left_s18_res.txt -> ripemd160_left_s18_d1_res.txt
        # 兼容 sha512_28step_res.txt -> sha512_28step_hw20_res.txt
        patterns.append(prefix + '*_res.txt')

    # 兼容没有扩展名或路径只给了主干的情况
    stem, ext = os.path.splitext(filename)
    if ext:
        patterns.append(stem + '*' + ext)

    # 去重但保持顺序
    deduped = []
    for pattern in patterns:
        if pattern and pattern not in deduped:
            deduped.append(pattern)
    return deduped


def find_matching_file_by_name(filename: str, allowed_dirs):
    """在允许目录内按文件名或动态模式查找最近修改的结果文件。"""
    matches = []
    patterns = build_filename_patterns(filename)
    for base in allowed_dirs:
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for name in files:
                if any(fnmatch.fnmatch(name, pattern) for pattern in patterns):
                    candidate = os.path.abspath(os.path.join(root, name))
                    if is_path_allowed(candidate, allowed_dirs):
                        matches.append(candidate)

    if not matches:
        return None
    return max(matches, key=lambda p: os.path.getmtime(p))


def resolve_result_file_path(raw_path: str):
    """
    将前端传来的 result_path/result_file 解析成真实存在的文件路径。
    返回: (resolved_path or None, searched_debug_list)
    """
    allowed_dirs = get_allowed_file_dirs()
    clean_path = normalize_path(raw_path)
    searched = []

    # 先尝试直接路径解析
    for candidate in iter_direct_candidate_paths(clean_path):
        abs_candidate = os.path.abspath(candidate)
        if abs_candidate not in searched:
            searched.append(abs_candidate)
        if os.path.isfile(abs_candidate) and is_path_allowed(abs_candidate, allowed_dirs):
            return abs_candidate, searched

    # 再按 basename 在结果目录中查找
    filename = os.path.basename(clean_path)
    if filename:
        matched = find_matching_file_by_name(filename, allowed_dirs)
        if matched:
            searched.append(f"pattern:{filename}")
            return matched, searched

    return None, searched


@app.route('/api/files', methods=['GET'])
def list_files():
    """
    列出结果目录中的文件
    
    参数: 
    - dir: 目录类型 (search_res, collision_pairs, 等)
    
    返回: 文件列表
    """
    dir_type = request.args.get('dir', 'search_res')
    
    dir_map = {
        'search_res': './results/search_res',
        'collision': './results/collision_pairs',
        'results': './results',
        'sat_tmp': './SAT_tmp'
    }
    
    target_dir = dir_map.get(dir_type, './results')
    abs_dir = os.path.abspath(target_dir)
    
    if not os.path.exists(abs_dir):
        return jsonify({"success": False, "error": "目录不存在"}), 404
    
    try:
        files = []
        for f in os.listdir(abs_dir):
            file_path = os.path.join(abs_dir, f)
            if os.path.isfile(file_path):
                files.append({
                    "name": f,
                    "path": file_path,
                    "size": os.path.getsize(file_path),
                    "modified": os.path.getmtime(file_path)
                })
        
        return jsonify({
            "success": True,
            "directory": target_dir,
            "files": files
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ================================================================================
# 错误处理
# ================================================================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({"success": False, "error": "接口不存在"}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({"success": False, "error": "服务器内部错误"}), 500


# ================================================================================
# 主入口
# ================================================================================

if __name__ == '__main__':
    print("="*60)
    print("MD结构哈希函数自动化分析平台 - API服务 v2.2 (修复版)")
    print("="*60)
    print("\n可用的correct模型:")
    for hash_name, steps in AVAILABLE_CORRECT_MODELS.items():
        print(f"  - {hash_name.upper()}: {', '.join(map(str, steps))}步")
    print("\nAPI端点:")
    print("  GET  /api/hashes              - 获取支持的哈希函数")
    print("  GET  /api/features/<name>     - 获取功能列表")
    print("  POST /api/analyze             - 执行分析")
    print("  POST /api/report              - 生成报告")
    print("  GET  /api/ai-status           - 检查AI状态")
    print("  GET  /api/health              - 健康检查")
    print("\n新增API (v2.1):")
    print("  POST /api/diagnose            - SAT失败诊断")
    print("  POST /api/explain             - 差分路径解释")
    print("  POST /api/ai/analyze-freestyle - AI自由叙述分析")
    print("\n新增API (v2.2):")
    print("  GET  /api/file?path=...       - 获取文件内容")
    print("  GET  /api/files?dir=...       - 列出目录文件")
    print("\n修复内容:")
    print("  - collision_verify 映射到 collision_analysis")
    print("  - 添加 correctness_verify 支持（仅特定步数）")
    print("\n服务地址: http://localhost:5000")
    print("="*60 + "\n")
    
    # 启动服务
    app.run(host='0.0.0.0', port=5000, debug=True)
