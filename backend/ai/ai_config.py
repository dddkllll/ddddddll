#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
MD结构哈希函数自动化分析平台 - AI配置模块
================================================================================
功能: 用于读取和管理AI相关的配置参数

本模块提供Ollama本地AI模型的配置管理功能，包括：
- 读取AI配置参数
- 检查AI服务状态
- 获取可用模型列表
================================================================================
"""

from configparser import ConfigParser
import os


def get_ai_config():
    """
    读取AI配置
    
    Returns:
        包含AI配置的字典
    """
    conf = ConfigParser()
    
    # 默认配置
    default_config = {
        'enable_ai': True,
        'model': 'deepseek-r1:1.5b',
        'api_url': 'http://localhost:11434/api/generate',
        'timeout': 120,
        'auto_verify': True
    }
    
    # 尝试读取配置文件
    if os.path.exists("config.ini"):
        try:
            conf.read("config.ini", encoding="utf-8")
            
            if conf.has_section('ai config'):
                return {
                    'enable_ai': conf.getboolean('ai config', 'enable_ai', fallback=True),
                    'model': conf.get('ai config', 'model', fallback='deepseek-r1:1.5b'),
                    'api_url': conf.get('ai config', 'api_url', fallback='http://localhost:11434/api/generate'),
                    'timeout': conf.getint('ai config', 'timeout', fallback=120),
                    'auto_verify': conf.getboolean('ai config', 'auto_verify_collision', fallback=True)
                }
        except Exception as e:
            print(f"[!] 读取AI配置出错: {str(e)}，使用默认配置")
    
    return default_config


def check_ai_service_available(api_url="http://localhost:11434/api/generate"):
    """
    检查AI服务是否可用
    
    Args:
        api_url: Ollama API端点地址
        
    Returns:
        (是否可用, 错误信息)
    """
    import requests
    
    try:
        # 尝试访问Ollama的tags接口
        base_url = api_url.replace('/api/generate', '')
        response = requests.get(f"{base_url}/api/tags", timeout=5)
        
        if response.status_code == 200:
            return True, "AI服务正常运行"
        else:
            return False, f"AI服务返回状态码: {response.status_code}"
    except requests.exceptions.ConnectionError:
        return False, "无法连接到AI服务，请确保Ollama已启动"
    except Exception as e:
        return False, f"检查AI服务时出错: {str(e)}"


def get_available_models(api_url="http://localhost:11434/api/generate"):
    """
    获取可用的AI模型列表
    
    Args:
        api_url: Ollama API端点地址
        
    Returns:
        模型名称列表
    """
    import requests
    
    try:
        base_url = api_url.replace('/api/generate', '')
        response = requests.get(f"{base_url}/api/tags", timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            models = [model['name'] for model in data.get('models', [])]
            return models
        else:
            return []
    except Exception as e:
        print(f"[!] 获取模型列表失败: {str(e)}")
        return []


def print_ai_status():
    """打印AI服务状态"""
    config = get_ai_config()
    
    print("="*60)
    print("AI服务状态检查")
    print("="*60)
    
    print(f"\n配置信息:")
    print(f"  - AI功能启用: {'是' if config['enable_ai'] else '否'}")
    print(f"  - 模型: {config['model']}")
    print(f"  - API地址: {config['api_url']}")
    print(f"  - 超时时间: {config['timeout']}秒")
    print(f"  - 自动验证: {'是' if config['auto_verify'] else '否'}")
    
    print(f"\n服务状态:")
    available, message = check_ai_service_available(config['api_url'])
    print(f"  - {message}")
    
    if available:
        models = get_available_models(config['api_url'])
        if models:
            print(f"\n可用模型:")
            for model in models:
                marker = " <-- 当前使用" if model == config['model'] else ""
                print(f"  - {model}{marker}")
        else:
            print(f"\n[!] 未找到任何模型，请使用 'ollama pull <model>' 下载模型")
    
    print("\n" + "="*60)
    
    return available


# ==================== 测试代码 ====================

if __name__ == '__main__':
    print_ai_status()
