# -*- coding: utf-8 -*-
"""
SHA-512 差分路径搜索与碰撞验证封装模块（修改版）
用于集成到主平台，调用STP求解器

基于SHA-512的28步和31步差分路径搜索实现
提供28步和31步差分路径搜索、correct验证以及碰撞验证功能
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import subprocess
from core import SAT_util
from utils.error_handler import raise_error
import time
import platform


class SHA512Search:
    """
    SHA-512差分路径搜索器
    支持28步和31步差分路径搜索（用于碰撞攻击）
    """

    def __init__(self, steps=28):
        """
        初始化SHA-512搜索器
        :param steps: 步数，支持28或31
        """
        if steps not in [28, 31]:
            raise_error(f"SHA-512搜索器目前只支持28或31步，当前指定为{steps}步")

        self.steps = steps
        self.temp_cvc = SAT_util.SAT_tmp_folder + f"sha512_{steps}step_temp.cvc"
        self.model = None

        # 根据步数设置参数
        if steps == 28:
            # 28步参数
            self.model_module = "find_dc_model_28_512"
            self.start_step = 8
            self.end_step = 19
            self.message_bound = 28
            self.init_HW = 100
            self.search_range = range(100, -1, -1)  # 从100递减到0
            self.message_differential = [8, 9, 13, 16, 18]
            self.op0 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op1 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op2 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op3 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op4 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op5 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            self.op7 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            # correct模型模块
            self.correct_model_module = "correct_dc_model_28_512"
        elif steps == 31:
            # 31步参数
            self.model_module = "find_dc_model_31_512"
            self.start_step = 5
            self.end_step = 19
            self.message_bound = 31
            self.init_HW = 60
            self.search_range = range(60, -1, -1)  # 从60递减到0
            self.message_differential = [5, 6, 7, 8, 9, 16, 18]
            self.op0 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op1 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op2 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op3 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op4 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op5 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
            self.op6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            self.op7 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            # correct模型模块
            self.correct_model_module = "correct_dc_model_31_512"

    def search(self, save_result=True, run_correct=True):
        """
        执行差分路径搜索
        :param save_result: 是否保存结果到search_res目录
        :param run_correct: 找到解后是否自动运行correct验证
        :return: (是否找到解, 最优汉明权重, 结果文件路径)
        """
        print(f"\n{'='*60}")
        print(f"SHA-512 {self.steps}步差分路径搜索")
        print(f"{'='*60}")
        print(f"搜索范围：汉明权重从 {self.init_HW} 递减到 0")
        print(f"起始步：{self.start_step}, 结束步：{self.end_step}")
        print(f"消息边界：{self.message_bound}")

        # 动态导入对应模型
        try:
            model_module = __import__(self.model_module)
            FunctionModel = model_module.FunctionModel
        except ImportError as e:
            raise_error(f"无法导入{self.model_module}模块: {str(e)}")

        # 执行搜索
        found = False
        final_hw = None
        result_content = None

        for hw in self.search_range:
            print(f"\n尝试汉明权重: {hw}")

            # 每次循环重新初始化模型（关键修复：避免约束条件累积）
            model = FunctionModel(self.init_HW, self.start_step, self.end_step, 
                                 self.message_bound, self.message_differential, 
                                 self.op0, self.op1, self.op2, self.op3, self.op4, self.op5, self.op6, self.op7)

            # 生成CVC文件内容
            model.main()
            model.assign_value()

            constrain = "".join(model._constraints)
            variable = "".join(model._declare)
            obj = model.obj_value(hw)
            query = '\nQUERY FALSE;\nCOUNTEREXAMPLE;'

            cvc_content = variable + constrain + obj + query

            # 写入临时CVC文件
            with open(self.temp_cvc, "w", encoding="utf-8") as f:
                f.write(cvc_content)

            # 调用STP求解器
            try:
                cmd = [SAT_util.stp_cmd, self.temp_cvc, "--cryptominisat", "--threads", "26"]
                print(f"调用STP: {' '.join(cmd)}")

                result = subprocess.check_output(cmd, timeout=3600).decode('utf-8')

                if "Valid." in result:
                    print(f"汉明权重 {hw} 不满足（UNSAT）")
                    if hw == 0:
                        print("已达搜索边界，未找到解")
                        break
                    continue
                else:
                    # 找到解
                    print(f"汉明权重 {hw} 满足（SAT）！")
                    found = True
                    final_hw = hw
                    result_content = result

                    # 保存结果
                    if save_result:
                        res_path = self._save_result(hw, result)

                    # 自动运行correct验证
                    if run_correct:
                        self._run_correct()
                    
                    try:
                        from ai_verifier import AICollisionVerifier
                        print("\n[*] 正在调用AI进行碰撞验证分析...")
                        verifier = AICollisionVerifier()
                        import time
                        time.sleep(1)
                        ai_report = verifier.verify_sha512_collision()
                        print("[+] AI验证完成")
                    except Exception as e:
                        print(f"[!] AI验证调用失败: {str(e)}")

                    break

            except subprocess.TimeoutExpired:
                print(f"汉明权重 {hw} 求解超时（>3600秒）")
                continue
            except Exception as e:
                print(f"STP求解出错: {str(e)}")
                continue

        if found:
            print(f"\n{'='*60}")
            print(f"搜索完成！找到最优差分路径（汉明权重: {final_hw}）")
            print(f"{'='*60}")
            res_path = self._save_result(final_hw, result_content) if save_result else None
            return True, final_hw, res_path
        else:
            print(f"\n{'='*60}")
            print(f"搜索完成！未找到满足条件的差分路径")
            print(f"{'='*60}")
            return False, None, None

    def _run_correct(self):
        """运行correct模型进行验证"""
        # 检查是否有对应的correct模型
        try:
            __import__(self.correct_model_module)
        except ImportError:
            print(f"[*] SHA-512 {self.steps}步暂无Correct验证，跳过")
            return
        
        print(f"\n{'='*60}")
        print(f"开始运行Correct验证（SHA-512 {self.steps}步）")
        print(f"{'='*60}")
        print("说明：Correct模型使用预设的差分路径约束进行验证")
        
        try:
            # 动态导入correct模型
            correct_module = __import__(self.correct_model_module)
            CorrectModel = correct_module.FunctionModel
            
            # 初始化correct模型（使用与find相同的参数）
            correct_model = CorrectModel(
                self.init_HW, self.start_step, self.end_step,
                self.message_bound, self.message_differential,
                self.op0, self.op1, self.op2, self.op3, self.op4, self.op5, self.op6, self.op7
            )
            
            # 运行correct solver
            print("[+] 调用correct模型solver()方法...")
            correct_model.solver()
            print("[+] Correct验证完成")
            
        except ImportError as e:
            print(f"[!] 无法导入correct模型 {self.correct_model_module}: {str(e)}")
        except Exception as e:
            print(f"[!] Correct验证过程出错: {str(e)}")
            import traceback
            traceback.print_exc()

    def run_correct_only(self):
        """仅运行correct模型（不先搜索）"""
        print(f"\n{'='*60}")
        print(f"直接运行Correct验证（SHA-512 {self.steps}步）")
        print(f"{'='*60}")
        print("说明：直接调用correct模型进行验证，不执行差分路径搜索")
        self._run_correct()

    def _save_result(self, hw, result_content):
        """保存搜索结果到search_res目录"""
        res_path = SAT_util.sha512_res_path(self.steps, hw)

        with open(res_path, "w", encoding="utf-8") as f:
            f.write(f"SHA-512 {self.steps}步差分路径搜索结果\n")
            f.write(f"{'='*60}\n")
            f.write(f"最优汉明权重: {hw}\n")
            f.write(f"起始步: {self.start_step}\n")
            f.write(f"结束步: {self.end_step}\n")
            f.write(f"消息边界: {self.message_bound}\n")
            f.write(f"搜索时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"{'='*60}\n\n")
            f.write("STP求解器输出:\n")
            f.write(result_content)

        print(f"结果已保存至: {res_path}")
        return res_path


class SHA512CollisionVerify:
    """
    SHA-512碰撞验证器
    编译并运行C++代码验证28步自由起始碰撞
    """

    # C++源代码（28步自由起始碰撞验证）
    CPP_SOURCE = r'''/**
 * SHA-512 implemented according to the specification:
 * http://csrc.nist.gov/publications/fips/fips180-4/fips-180-4.pdf
 */
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>
#include <cstdint>

// Constants used in hash algorithm
const uint64_t K[] = {0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
                      0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
                      0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
                      0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
                      0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
                      0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
                      0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
                      0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
                      0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
                      0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817};

std::vector<uint64_t> H;
uint64_t W[80];
uint64_t hash_block[8];
uint64_t a, b, c, d, e, f, g, h;
uint64_t T1, T2;

const void init_hash(uint64_t h0[])
{
    H.push_back(h0[0]);
    H.push_back(h0[1]);
    H.push_back(h0[2]);
    H.push_back(h0[3]);
    H.push_back(h0[4]);
    H.push_back(h0[5]);
    H.push_back(h0[6]);
    H.push_back(h0[7]);
}

const uint64_t ROTR(const uint64_t &n, const uint64_t &x)
{
    return (x >> n) | (x << (64 - n));
}

const uint64_t SHR(const uint64_t &n, const uint64_t &x)
{
    return x >> n;
}

const uint64_t Ch(const uint64_t &x, const uint64_t &y, const uint64_t &z)
{
    return (x & y) ^ (~x & z);
}

const uint64_t Maj(const uint64_t &x, const uint64_t &y, const uint64_t &z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}

const uint64_t lsigma0(const uint64_t &x)
{
    return ROTR(28, x) ^ ROTR(34, x) ^ ROTR(39, x);
}

const uint64_t lsigma1(const uint64_t &x)
{
    return ROTR(14, x) ^ ROTR(18, x) ^ ROTR(41, x);
}

const uint64_t ssigma0(const uint64_t &x)
{
    return ROTR(1, x) ^ ROTR(8, x) ^ SHR(7, x);
}

const uint64_t ssigma1(const uint64_t &x)
{
    return ROTR(19, x) ^ ROTR(61, x) ^ SHR(6, x);
}

const void compute_hash(std::vector<uint64_t> M)
{
    for (int t = 0; t <= 15; ++t)
        W[t] = M[t];
    for (int t = 16; t < 80; ++t)
        W[t] = ssigma1(W[t - 2]) + W[t - 7] + ssigma0(W[t - 15]) + W[t - 16];

    a = H[0];
    b = H[1];
    c = H[2];
    d = H[3];
    e = H[4];
    f = H[5];
    g = H[6];
    h = H[7];

    for (int t = 0; t <= 27; ++t)
    {
        T1 = h + lsigma1(e) + Ch(e, f, g) + K[t] + W[t];
        T2 = lsigma0(a) + Maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }

    hash_block[0] = (a + H[0]);
    hash_block[1] = (b + H[1]);
    hash_block[2] = (c + H[2]);
    hash_block[3] = (d + H[3]);
    hash_block[4] = (e + H[4]);
    hash_block[5] = (f + H[5]);
    hash_block[6] = (g + H[6]);
    hash_block[7] = (h + H[7]);
}

const void output_hash()
{
    for (int i = 0; i < 8; ++i)
        std::cout << std::hex << std::setw(16) << std::setfill('0') << hash_block[i] << " ";
    std::cout << std::endl;
}

int main()
{
    uint64_t h0[] = {0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                     0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179};
    std::vector<uint64_t> W0;

    W0.push_back(0x1f736d69a0368ef6);
    W0.push_back(0x7277e5081ad1c198);
    W0.push_back(0xe953a3cdc4cbe577);
    W0.push_back(0xbd05f6a203b2f75f);
    W0.push_back(0xdd18b3e39f563fca);
    W0.push_back(0xcad0a5bb69049fcd);
    W0.push_back(0x4d0dd2a06e2efdc0);
    W0.push_back(0x86db19c26fc2e1cf);
    W0.push_back(0x184949e92cdd314);
    W0.push_back(0x82fb3c1420112000);
    W0.push_back(0xe4930d9b8295ab26);
    W0.push_back(0x5500d3a2f30a3402);
    W0.push_back(0x26f0aa8790cb1813);
    W0.push_back(0xa9c09c5c5015bc0d);
    W0.push_back(0x53892c5a64e94edb);
    W0.push_back(0x8e60d500013a1932);

    init_hash(h0);
    compute_hash(W0);
    output_hash();

    std::vector<uint64_t> W1;

    W1.push_back(0x1f736d69a0368ef6);
    W1.push_back(0x7277e5081ad1c198);
    W1.push_back(0xe953a3cdc4cbe577);
    W1.push_back(0xbd05f6a203b2f75f);
    W1.push_back(0xdd18b3e39f563fca);
    W1.push_back(0xcad0a5bb69049fcd);
    W1.push_back(0x4d0dd2a06e2efdc0);
    W1.push_back(0x86db19c26fc2e1cf);
    W1.push_back(0x37a8f464c0bb995);
    W1.push_back(0x83033bd41e111fff);
    W1.push_back(0xe4930d9b8295ab26);
    W1.push_back(0x5500d3a2f30a3402);
    W1.push_back(0x26f0aa8790cb1813);
    W1.push_back(0xa9809e5c4015bc45);
    W1.push_back(0x53892c5a64e94edb);
    W1.push_back(0x8e60d500013a1932);

    compute_hash(W1);
    output_hash();
}
'''

    def __init__(self):
        self.system = platform.system()
        self.tool_dir = "./tools/sha512"
        self.cpp_file = os.path.join(self.tool_dir, "sha512_28step_verify.cpp")
        self.exe_file = os.path.join(self.tool_dir, "sha512_28step_verify.exe" if self.system == "Windows" else "sha512_28step_verify")

        # 确保工具目录存在
        os.makedirs(self.tool_dir, exist_ok=True)

    def _compile(self):
        """编译C++代码"""
        # 写入源文件
        print(f"[*] 更新C++源文件...")
        with open(self.cpp_file, 'w', encoding='utf-8') as f:
            f.write(self.CPP_SOURCE)
        print(f"[+] 已更新: {self.cpp_file}")

        # 删除旧的可执行文件
        if os.path.exists(self.exe_file):
            print("[*] 删除旧的可执行文件...")
            os.remove(self.exe_file)

        # 编译
        if not os.path.exists(self.exe_file):
            print(f"[*] 正在编译C++代码...")

            if self.system == "Windows":
                cmd = ["g++", "-O3", "-std=c++11", "-static", "-o", self.exe_file, self.cpp_file]
            else:
                cmd = ["g++", "-O3", "-std=c++11", "-static", "-o", self.exe_file, self.cpp_file]

            try:
                result = subprocess.run(cmd, capture_output=True, text=True, check=True)
                print(f"[+] 编译成功: {self.exe_file}")
            except subprocess.CalledProcessError as e:
                raise_error(f"C++编译失败: {e.stderr}\n请确保已安装g++编译器")
            except FileNotFoundError:
                raise_error("未找到g++编译器！请安装g++")

    def verify(self):
        """
        执行碰撞验证
        验证28步自由起始碰撞示例
        """
        print(f"\n{'='*60}")
        print("SHA-512 28步自由起始碰撞验证")
        print(f"{'='*60}")
        print("验证提供的碰撞对示例")
        print("初始值h0为标准IV")
        print("消息W0和W1在特定位置有差异\n")

        # 编译
        self._compile()

        # 执行
        print("[*] 执行碰撞验证程序...")
        try:
            result = subprocess.run(
                [self.exe_file],
                capture_output=True,
                text=True,
                timeout=30
            )

            output = result.stdout
            print("\n程序输出:")
            print(output)

            # 解析输出
            lines = output.strip().split('\n')
            if len(lines) >= 2:
                hash1 = lines[0].strip()
                hash2 = lines[1].strip()

                print(f"\n{'='*60}")
                print("验证结果分析")
                print(f"{'='*60}")
                print(f"第一组消息哈希: {hash1}")
                print(f"第二组消息哈希: {hash2}")

                if hash1 == hash2:
                    print("\n[✓] 验证成功！两组消息产生相同的28步哈希值")
                    print("    这是一个有效的28步自由起始碰撞！")
                else:
                    print("\n[✗] 验证失败！哈希值不匹配")
                    print("    注意：这可能是预期的，因为代码计算的是28步而非完整哈希")

            # 保存结果到 collision_pairs 文件夹
            res_path = SAT_util.collision_res_path("sha512", 28, None)
            with open(res_path, 'w', encoding='utf-8') as f:
                f.write("SHA-512 28步自由起始碰撞验证结果\n")
                f.write(f"{'='*60}\n")
                f.write(f"验证时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"碰撞类型: 自由起始碰撞 (Free-Start Collision)\n")
                f.write(f"步数: 28步\n\n")
                f.write("程序输出:\n")
                f.write(output)
                
                # 添加哈希对比结果
                lines = output.strip().split('\n')
                if len(lines) >= 2:
                    hash1 = lines[0].strip()
                    hash2 = lines[1].strip()
                    f.write(f"\n{'='*60}\n")
                    f.write("哈希对比结果:\n")
                    f.write(f"第一组消息哈希: {hash1}\n")
                    f.write(f"第二组消息哈希: {hash2}\n")
                    if hash1 == hash2:
                        f.write("\n[✓] 验证成功！这是一个有效的28步自由起始碰撞！\n")
                    else:
                        f.write("\n[✗] 验证失败！哈希值不匹配\n")

            print(f"\n[+] 碰撞验证结果已保存至: {res_path}")
            print(f"    文件包含：验证时间、程序输出、哈希对比结果")

        except subprocess.TimeoutExpired:
            print("[!] 程序执行超时")
        except Exception as e:
            raise_error(f"验证过程出错: {str(e)}")


def run_sha512_attack(choice):
    """
    SHA-512攻击主入口函数，供main.py调用
    :param choice: '1'-28步搜索, '2'-31步搜索, '3'-碰撞验证,
                   '4'-28步correct, '5'-31步correct
    """
    print("\n" + "="*60)
    print("  SHA-512 差分路径搜索与碰撞验证模块")
    print("  支持28步和31步差分路径搜索")
    print("="*60)

    if choice == '1':
        print("\n[28步差分路径搜索]")
        print("说明：28步差分路径搜索")
        print("预期结果：汉明权重约80-100\n")
        searcher = SHA512Search(steps=28)
        found, hw, path = searcher.search()
        if found:
            print(f"\n[+] 28步搜索成功！最优汉明权重: {hw}")
        else:
            print("\n[-] 28步搜索未找到解")

    elif choice == '2':
        print("\n[31步差分路径搜索]")
        print("说明：31步差分路径搜索")
        print("预期结果：汉明权重约50-60\n")
        searcher = SHA512Search(steps=31)
        found, hw, path = searcher.search()
        if found:
            print(f"\n[+] 31步搜索成功！最优汉明权重: {hw}")
        else:
            print("\n[-] 31步搜索未找到解")

    elif choice == '3':
        print("\n[28步自由起始碰撞验证]")
        print("说明：验证提供的28步碰撞对示例")
        print("这是自由起始碰撞（Free-Start Collision）的验证\n")
        verifier = SHA512CollisionVerify()
        verifier.verify()
    
    elif choice == '4':
        print("\n[28步Correct验证]")
        print("说明：直接运行correct模型进行28步验证")
        print("使用预设的差分路径约束\n")
        searcher = SHA512Search(steps=28)
        searcher.run_correct_only()
    
    elif choice == '5':
        print("\n[31步Correct验证]")
        print("说明：直接运行correct模型进行31步验证")
        print("使用预设的差分路径约束\n")
        searcher = SHA512Search(steps=31)
        searcher.run_correct_only()

    else:
        print(f"\n[!] 无效选项: {choice}")
        print("可用选项: 1-28步搜索, 2-31步搜索, 3-碰撞验证, 4-28步correct, 5-31步correct")


# 如果直接运行此文件，执行测试
if __name__ == '__main__':
    # 测试28步搜索
    searcher = SHA512Search(steps=28)
    searcher.search()