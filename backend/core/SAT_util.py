import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from utils.error_handler import raise_error

file_path_separator = "/"

SAT_tmp_folder = "./SAT_tmp/"
CaDiCaL_cmd = "./bin/cadical"
espresso_cmd = "./bin/espresso"
stp_cmd = "./bin/stp"
library_path = "./bin/lib"
env_para = {}
del_cmd = "rm"

search_result_folder = "search_res/"

# system_type: windows or linux
def set_cmd_str(system_type):
    global file_path_separator, SAT_tmp_folder, CaDiCaL_cmd, espresso_cmd, stp_cmd, library_path, env_para, del_cmd
    if system_type == "windows":
        file_path_separator = "\\"
        del_cmd = "del"
    elif system_type == "linux":
        file_path_separator = "/"
        del_cmd = "rm"
    else:
        raise_error("未识别的系统配置: {}".format(system_type))
    
    SAT_tmp_folder = ".{0}SAT_tmp{0}".format(file_path_separator)
    CaDiCaL_cmd = ".{0}bin{0}cadical".format(file_path_separator)
    espresso_cmd = ".{0}bin{0}espresso".format(file_path_separator)
    stp_cmd = ".{0}bin{0}stp".format(file_path_separator)
    library_path = ".{0}bin{0}lib".format(file_path_separator)
    env_para = os.environ.copy()
    env_para["LD_LIBRARY_PATH"] = library_path

    if system_type == "windows":
        CaDiCaL_cmd += ".exe"
        espresso_cmd += ".exe"
        stp_cmd += ".exe"

def set_search_result_folder(folder: str):
    global search_result_folder
    search_result_folder = folder
    if (not folder.endswith("/")) and (not folder.endswith("\\")):
        search_result_folder += file_path_separator

def search_res_path(cipher_name, search_type, whether_consider_pr=True, round_number=None):
    global search_result_folder
    if search_type == "diff_linear":
        search_type = "dl"
    elif search_type == "real":
        search_type = "idc"
    elif search_type == "diff_real":
        search_type = "hash"
    elif search_type == "diff":
        if not whether_consider_pr:
            search_type = "diff_activeSBox"
    elif search_type == "linear":
        if not whether_consider_pr:
            search_type = "linear_activeSBox"
    # 如果指定了轮数，将轮数信息加入文件名
    if round_number is not None:
        return search_result_folder + cipher_name + "_" + search_type + "_r" + str(round_number) + "_res.txt"
    else:
        return search_result_folder + cipher_name + "_" + search_type + "_res.txt"

# 由变量子句列表clauses构造DIMACS格式SAT求解器输入文件
def construct_dimacs_input(file_path, clauses, var_number):
    f = open(file_path, mode="w", encoding="utf-8")
    f.write(f"p cnf {var_number} {len(clauses)}\n")
    for clause in clauses:
        assert len(clause) > 0
        for v in clause:
            f.write(f"{v} ")
        f.write("0\n")
    f.close()

# 由SAT求解器输出文件file_path解析出每个变量的取值
# 若UNSAT, 返回空列表
def get_var_solution(file_path):
    var_solution = [-1]
    with open(file_path, mode="r", encoding="utf-8") as f:
        while True:
            line = f.readline().split()
            if line[0] == "s":
                break
        if line[1] == "SATISFIABLE":
            line = f.readline().split()
            assert line[0] == "v"
            while line[0] == "v":
                for i in line[1:]:
                    if int(i) == 0:
                        break
                    assert abs(int(i)) == len(var_solution)
                    if int(i) < 0:
                        var_solution.append(0)
                    else:
                        var_solution.append(1)
                line = f.readline().split()
    if len(var_solution) == 1:
        return []
    else:
        return var_solution
    
# ==================== RIPEMD-160 专用函数 ====================

def ripemd_res_path(branch, steps, diff_count=None):
    """
    生成RIPEMD-160左右分支搜索结果文件路径
    :param branch: 'left' 或 'right'
    :param steps: 步数
    :param diff_count: 差分个数（可选）
    :return: 完整的文件路径字符串
    """
    global search_result_folder
    branch_str = "left" if branch == 'left' else "right"
    
    if diff_count is not None:
        filename = f"ripemd160_{branch_str}_s{steps}_d{diff_count}_res.txt"
    else:
        filename = f"ripemd160_{branch_str}_s{steps}_res.txt"
    
    return search_result_folder + filename

def set_stp_path(stp_path, system_type="linux"):
    """
    设置STP求解器路径，根据系统类型自动处理后缀
    :param stp_path: STP可执行文件路径
    :param system_type: 'windows' 或 'linux'
    """
    global stp_cmd
    stp_cmd = stp_path
    # 确保Windows系统下路径格式正确
    if system_type == "windows" and not stp_cmd.endswith(".exe"):
        stp_cmd += ".exe"

# ==================== SHA-256 专用函数 ====================

def sha256_res_path(steps, hw=None):
    """
    生成SHA-256搜索结果文件路径
    :param steps: 步数（31或39）
    :param hw: 汉明权重（可选）
    :return: 完整的文件路径字符串
    """
    global search_result_folder
    
    if hw is not None:
        filename = f"sha256_{steps}step_hw{hw}_res.txt"
    else:
        filename = f"sha256_{steps}step_res.txt"
    
    return search_result_folder + filename

# ==================== 碰撞对专用路径管理 ====================

collision_result_folder = "collision_pairs/"

def set_collision_result_folder(folder: str):
    """设置碰撞对保存文件夹"""
    global collision_result_folder, file_path_separator
    collision_result_folder = folder
    if (not folder.endswith("/")) and (not folder.endswith("\\")):
        collision_result_folder += file_path_separator

def collision_res_path(cipher_name, round_number=None, collision_id=None):
    """
    生成碰撞对结果文件路径
    :param cipher_name: 算法名称（如ripemd128）
    :param round_number: 轮数/步数（如46）
    :param collision_id: 碰撞对标识（可选，如时间戳或hash值）
    """
    global collision_result_folder
    filename = f"{cipher_name}"
    if round_number is not None:
        filename += f"_{round_number}step"
    if collision_id is not None:
        filename += f"_{collision_id}"
    filename += "_collision.txt"
    
    return collision_result_folder + filename

# ==================== SHA-512 专用函数 ====================

def sha512_res_path(steps, hw=None):
    """
    生成SHA-512搜索结果文件路径
    :param steps: 步数（28或31）
    :param hw: 汉明权重（可选）
    :return: 完整的文件路径字符串
    """
    global search_result_folder

    if hw is not None:
        filename = f"sha512_{steps}step_hw{hw}_res.txt"
    else:
        filename = f"sha512_{steps}step_res.txt"

    return search_result_folder + filename