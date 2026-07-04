# modules/sha256_search.py
# -*- coding: utf-8 -*-
"""
SHA-256 差分路径搜索与碰撞验证封装模块（扩展版）
用于集成到主平台，调用STP求解器

提供31/37步差分路径搜索、局部碰撞搜索、correct验证和碰撞验证功能
"""

import sys
import os
import glob
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import subprocess
from core import SAT_util
from utils.error_handler import raise_error
import time
import platform
import re


class SHA256Search:
    """
    SHA-256差分路径搜索器
    支持31/37步差分路径搜索
    """
    
    # 支持的步数配置
    SUPPORTED_STEPS = {
        31: {
            "model_module": "find_dc_model_31_256",
            "correct_model_module": "correct_dc_model_31_256",
            "unit_function": "models.unit_function_256",  # 旧版
            "constrain_module": "core.constrain_condition",  # 旧版
            "start_step": 5,
            "end_step": 19,
            "message_bound": 31,
            "init_HW": 60,
            "search_range": range(60, -1, -1),
            "message_differential": [5, 6, 7, 8, 9, 16, 18],
            "op0": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op1": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op2": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op3": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op4": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op5": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op6": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
            "op7": [0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op8": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
        37: {
            "model_module": "find_dc_model_37_256",
            "correct_model_module": "correct_dc_model_37_256",
            "unit_function": "models.unit_function_256_v2",  # 新版
            "constrain_module": "core.constrain_condition_v2",  # 新版
            "start_step": 6,
            "end_step": 24,
            "message_bound": 37,
            "init_HW": 97,
            "search_range": range(97, -1, -1),
            "message_differential": [6, 7, 9, 14, 22, 23],
            "op0": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op1": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 2, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op2": [0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op3": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op4": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op5": [0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op6": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op7": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op8": [0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "op9": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
    }
    
    def __init__(self, steps=31):
        """
        初始化SHA-256搜索器
        :param steps: 步数，支持31/37；36步已禁用，避免误用未经核验的搜索模型
        """
        if steps not in self.SUPPORTED_STEPS:
            supported = ", ".join(map(str, self.SUPPORTED_STEPS.keys()))
            raise_error(f"SHA-256搜索器支持步数: {supported}，当前指定为{steps}步")
        
        self.steps = steps
        self.config = self.SUPPORTED_STEPS[steps]
        
        self.temp_cvc = SAT_util.SAT_tmp_folder + f"sha256_{steps}step_temp.cvc"
        self.model = None
        
        # 从配置加载参数
        self.model_module = self.config["model_module"]
        self.correct_model_module = self.config["correct_model_module"]
        self.start_step = self.config["start_step"]
        self.end_step = self.config["end_step"]
        self.message_bound = self.config["message_bound"]
        self.init_HW = self.config["init_HW"]
        self.search_range = self.config["search_range"]
        self.message_differential = self.config["message_differential"]
        
        # 操作模式参数
        self.op0 = self.config["op0"]
        self.op1 = self.config["op1"]
        self.op2 = self.config["op2"]
        self.op3 = self.config["op3"]
        self.op4 = self.config["op4"]
        self.op5 = self.config["op5"]
        self.op6 = self.config.get("op6", [0] * steps)
        self.op7 = self.config.get("op7", [0] * steps)
        self.op8 = self.config.get("op8", [0] * steps)
        self.op9 = self.config.get("op9", [0] * steps)
    
    def _make_find_model(self, FunctionModel):
        """按当前步数初始化差分路径搜索模型。"""
        if self.steps == 31:
            return FunctionModel(
                self.init_HW, self.start_step, self.end_step,
                self.message_bound, self.message_differential,
                self.op0, self.op1, self.op2, self.op3, self.op4,
                self.op5, self.op6, self.op7, self.op8
            )
        return FunctionModel(
            self.start_step, self.end_step,
            self.message_bound, self.message_differential,
            self.op0, self.op1, self.op2, self.op3, self.op4,
            self.op5, self.op6, self.op7, self.op8, self.op9
        )

    @staticmethod
    def _is_unsat(stp_output):
        """STP 对 QUERY FALSE 返回 Valid. 表示当前约束无反例，即不可满足。"""
        stripped = stp_output.strip()
        return stripped.startswith("Valid.") and "Invalid." not in stripped

    @staticmethod
    def _extract_pro_value(stp_output):
        """从 STP 反例中解析目标变量 pro 的实际取值。"""
        match = re.search(r"ASSERT\(\s*pro\s*=\s*(0b[01]+|0x[0-9a-fA-F]+|\d+)\s*\);", stp_output)
        if not match:
            match = re.search(r"\bpro\s*=\s*(0b[01]+|0x[0-9a-fA-F]+|\d+)", stp_output)
        if not match:
            return None
        value = match.group(1)
        if value.startswith("0b"):
            return int(value[2:], 2)
        if value.startswith("0x"):
            return int(value[2:], 16)
        return int(value)

    def _build_cvc_content(self, FunctionModel, condition_bound):
        """生成指定条件数上界下的 CVC 查询。"""
        model = self._make_find_model(FunctionModel)
        model.main()
        model.assign_value()

        declarations = "".join(model._declare)
        constraints = "".join(model._constraints)
        objective = model.obj_value(condition_bound)
        query = "\nQUERY FALSE;\nCOUNTEREXAMPLE;"
        return declarations + constraints + objective + query

    def search(self, save_result=True, run_correct=True):
        """
        执行差分路径搜索。
        对 37 步模型，严格复刻开源代码的优化逻辑：
        先给出条件数上界，SAT 后读取 STP 模型中的实际 pro，
        再继续测试 pro-1，直到 UNSAT，从而证明最优条件数。
        :param save_result: 是否保存结果到search_res目录
        :param run_correct: 找到最优解后是否自动运行correct验证
        :return: (是否找到解, 最优条件数, 结果文件路径)
        """
        print(f"\n{'='*60}")
        print(f"SHA-256 {self.steps}步差分路径搜索")
        print(f"{'='*60}")
        print(f"起始步：{self.start_step}, 结束步：{self.end_step}")
        print(f"消息边界：{self.message_bound}")

        try:
            model_module = __import__(self.model_module)
            FunctionModel = model_module.FunctionModel
        except ImportError as e:
            raise_error(f"无法导入{self.model_module}模块: {str(e)}")

        # 31步旧模型保持原有线性扫描逻辑，避免改变旧实验语义。
        if self.steps == 31:
            return self._search_legacy_first_sat(FunctionModel, save_result, run_correct)

        print(f"优化目标：最小化差分路径条件数 pro")
        print(f"搜索方式：参考开源代码，SAT后读取实际pro并继续验证pro-1")

        found = False
        final_conditions = None
        result_content = None
        condition_bound = self.init_HW - 1  # 开源代码中 pro=97，首次查询 pro-1，即96。

        while condition_bound >= 0:
            print(f"\n尝试条件数上界: {condition_bound}")
            cvc_content = self._build_cvc_content(FunctionModel, condition_bound)

            with open(self.temp_cvc, "w", encoding="utf-8") as f:
                f.write(cvc_content)

            try:
                cmd = [SAT_util.stp_cmd, self.temp_cvc, "--cryptominisat", "--threads", "56"]
                print(f"调用STP: {' '.join(cmd)}")
                result = subprocess.check_output(cmd, timeout=3600).decode("utf-8")
            except subprocess.TimeoutExpired:
                print(f"条件数上界 {condition_bound} 求解超时（>3600秒），继续尝试更低上界可能意义不大")
                break
            except Exception as e:
                print(f"STP求解出错: {str(e)}")
                break

            if self._is_unsat(result):
                print(f"条件数 <= {condition_bound} 不满足（UNSAT）")
                break

            actual_pro = self._extract_pro_value(result)
            if actual_pro is None:
                print("[!] 未能从STP输出解析pro，退回使用当前上界作为候选值")
                actual_pro = condition_bound

            print(f"找到可满足路径：模型实际条件数 pro = {actual_pro}（当前上界 {condition_bound}）")
            found = True
            final_conditions = actual_pro
            result_content = result

            if actual_pro <= 0:
                break

            # 关键：不能在第一个SAT处停止；必须继续验证 pro-1 是否UNSAT。
            next_bound = actual_pro - 1
            if next_bound >= condition_bound:
                next_bound = condition_bound - 1
            condition_bound = next_bound

        if found:
            print(f"\n{'='*60}")
            print(f"搜索完成！最优差分路径条件数: {final_conditions}")
            print(f"{'='*60}")
            res_path = self._save_result(final_conditions, result_content) if save_result else None

            if run_correct:
                self._run_correct()

            return True, final_conditions, res_path

        print(f"\n{'='*60}")
        print("搜索完成！未找到满足条件的差分路径")
        print(f"{'='*60}")
        return False, None, None

    def _search_legacy_first_sat(self, FunctionModel, save_result=True, run_correct=True):
        """31步旧模型沿用原先的逐上界扫描逻辑。"""
        found = False
        final_hw = None
        result_content = None

        print(f"搜索范围：条件数从 {self.init_HW} 递减")
        for hw in self.search_range:
            print(f"\n尝试条件数: {hw}")
            cvc_content = self._build_cvc_content(FunctionModel, hw)

            with open(self.temp_cvc, "w", encoding="utf-8") as f:
                f.write(cvc_content)

            try:
                cmd = [SAT_util.stp_cmd, self.temp_cvc, "--cryptominisat", "--threads", "56"]
                print(f"调用STP: {' '.join(cmd)}")
                result = subprocess.check_output(cmd, timeout=3600).decode("utf-8")

                if self._is_unsat(result):
                    print(f"条件数 {hw} 不满足（UNSAT）")
                    continue

                print(f"条件数 {hw} 满足（SAT）！")
                found = True
                final_hw = hw
                result_content = result
                break
            except subprocess.TimeoutExpired:
                print(f"条件数 {hw} 求解超时（>3600秒）")
                continue
            except Exception as e:
                print(f"STP求解出错: {str(e)}")
                continue

        if found:
            print(f"\n{'='*60}")
            print(f"搜索完成！找到差分路径（条件数: {final_hw}）")
            print(f"{'='*60}")
            res_path = self._save_result(final_hw, result_content) if save_result else None
            if run_correct:
                self._run_correct()
            return True, final_hw, res_path

        print(f"\n{'='*60}")
        print("搜索完成！未找到满足条件的差分路径")
        print(f"{'='*60}")
        return False, None, None

    def _run_correct(self):
        """运行correct模型进行验证"""
    
        # 检查是否有对应的correct模型
        try:
            __import__(self.correct_model_module)
        except ImportError:
            print(f"[*] SHA-256 {self.steps}步暂无Correct验证，跳过")
            return

        print(f"\n{'='*60}")
        print(f"开始运行Correct验证（SHA-256 {self.steps}步）")
        print(f"{'='*60}")
        print("说明：Correct模型使用预设的差分路径约束进行验证")
        
        try:
            # 动态导入correct模型
            correct_module = __import__(self.correct_model_module)
            CorrectModel = correct_module.FunctionModel
            
            # 初始化correct模型（使用与find相同的参数）
            if self.steps == 31:
                correct_model = CorrectModel(
                    self.init_HW, self.start_step, self.end_step,
                    self.message_bound, self.message_differential,
                    self.op0, self.op1, self.op2, self.op3, self.op4, self.op5, self.op6, self.op7
                )
            else:  # 37步
                correct_model = CorrectModel(
                    self.start_step, self.end_step,
                    self.message_bound, self.message_differential,
                    self.op0, self.op1, self.op2, self.op3, self.op4,
                    self.op5, self.op6, self.op7, self.op8, self.op9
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
        print(f"直接运行Correct验证（SHA-256 {self.steps}步）")
        print(f"{'='*60}")
        print("说明：直接调用correct模型进行验证，不执行差分路径搜索")
        self._run_correct()
    
    def _save_result(self, hw, result_content):
        """保存搜索结果到search_res目录"""
        res_path = SAT_util.search_res_path("sha256", "diff_real", True, self.steps)
        
        with open(res_path, "w", encoding="utf-8") as f:
            f.write(f"SHA-256 {self.steps}步差分路径搜索结果\n")
            f.write(f"{'='*60}\n")
            f.write(f"最优条件数: {hw}\n")
            f.write(f"起始步: {self.start_step}\n")
            f.write(f"结束步: {self.end_step}\n")
            f.write(f"消息边界: {self.message_bound}\n")
            f.write(f"搜索时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"{'='*60}\n\n")
            f.write("STP求解器输出:\n")
            f.write(result_content)
        
        print(f"结果已保存至: {res_path}")
        return res_path


class SHA256LocalCollisionSearch:
    """
    SHA-256局部碰撞搜索器
    基于search_local_collision_model_37.py实现
    """
    
    def __init__(self, attack_step=37):
        """
        初始化局部碰撞搜索器
        :param attack_step: 攻击步数，默认37
        """
        self.attack_step = attack_step
        self.result_dir = f"./{attack_step}result/"
        
        # 确保结果目录存在
        os.makedirs(self.result_dir, exist_ok=True)
    
    def search(self, spans_step_range=None, start_step_range=None):
        """
        执行局部碰撞搜索
        
        :param spans_step_range: 跨度步数范围，默认range(14, 25)
        :param start_step_range: 起始步数范围，默认range(5, 10)
        :return: 搜索结果列表
        """
        spans_step_range = spans_step_range or range(14, 25)
        start_step_range = start_step_range or range(5, 10)
        
        results = []
        
        for spans_step in spans_step_range:
            for start_step in start_step_range:
                # 跳过超出范围的组合
                if start_step + spans_step > self.attack_step:
                    continue
                
                print("-" * 72)
                print(f"attackStep: {self.attack_step}, spansStep: {spans_step}, startStep: {start_step}")
                
                # 重置全局状态
                declare = []
                constraints = []
                
                # 构建约束
                self._build_constraints(declare, constraints, start_step, spans_step)
                
                # 求解
                result = self._solver(start_step, spans_step, declare, constraints)
                if result:
                    results.append(result)
                
                # 清理临时文件
                self._cleanup_files(spans_step, start_step)
        
        return results
    
    def _save_variable(self, s, declare, length=1):
        """辅助函数：保存变量声明"""
        temp = s + ": BITVECTOR(%s);\n" % str(length)
        if temp not in declare:
            declare.append(temp)
        return s
    
    def _build_constraints(self, declare, constraints, start_step, spans_step):
        """构建局部碰撞约束"""
        
        # 消息字变量
        W = [self._save_variable("W_%s" % str(i), declare) for i in range(self.attack_step)]
        Condition_Num = [self._save_variable("ConditionNum_%s" % str(i + 16), declare) 
                        for i in range(self.attack_step - 16)]
        
        # 约束更新模式
        constraints_update = [
            '000000', '000110', '001010', '001101', '001110', '010010', 
            '010101', '010110', '011001', '011010', '011101', '011110',
            '100010', '100101', '100110', '101001', '101010', '101101',
            '101110', '110001', '110010', '110101', '110110', '111001',
            '111010', '111101', '111110'
        ]
        
        # 消息扩展约束
        temp = ""
        for i in range(16, self.attack_step):
            temp += "ASSERT %s@%s@%s@%s@%s@%s = 0bin%s " % (
                W[i-2], W[i-7], W[i-15], W[i-16], W[i], Condition_Num[i-16],
                constraints_update[0]
            )
            for j in range(1, len(constraints_update) - 1):
                temp += "OR %s@%s@%s@%s@%s@%s = 0bin%s " % (
                    W[i-2], W[i-7], W[i-15], W[i-16], W[i], Condition_Num[i-16],
                    constraints_update[j]
                )
            temp += "OR %s@%s@%s@%s@%s@%s = 0bin%s;\n" % (
                W[i-2], W[i-7], W[i-15], W[i-16], W[i], Condition_Num[i-16],
                constraints_update[-1]
            )
        constraints.append(temp)
        
        # 初始值约束
        for i in range(self.attack_step):
            if i < start_step:
                constraints.append("ASSERT %s = 0bin0;\n" % W[i])
            elif i > start_step + spans_step - 1:
                constraints.append("ASSERT %s = 0bin0;\n" % W[i])
            elif i == start_step or i == start_step + spans_step - 1:
                constraints.append("ASSERT %s = 0bin1;\n" % W[i])
    
    def _obj_value(self, object_value, start_step, spans_step, declare):
        """构建目标函数"""
        W = [self._save_variable("W_%s" % str(i), declare) 
             for i in range(self.attack_step)]
        Condition_Num = [self._save_variable("ConditionNum_%s" % str(i + 16), declare) 
                        for i in range(self.attack_step - 16)]
        
        obj = "active: BITVECTOR(7);\n"
        obj += "ASSERT active = BVPLUS(7,"
        
        for i in range(16, self.attack_step):
            obj += "0bin000000@%s," % (Condition_Num[i-16])
        
        for i in range(start_step, start_step + spans_step):
            if i == start_step + spans_step - 1:
                obj += "0bin000000@%s);\n" % (W[i])
            else:
                obj += "0bin000000@%s," % (W[i])
        
        obj += "ASSERT BVLE(active, 0bin%s);\n" % bin(object_value)[2:].zfill(7)
        return obj
    
    def _exhaust_solution(self, W_value):
        """排除已找到的解"""
        if not W_value:
            return ""
        
        exhaust = ""
        for solution in W_value:
            temp = "ASSERT "
            for i in range(len(solution)):
                if i == len(solution) - 1:
                    temp += "NOT(%s = 0bin%s);\n" % (solution[i][0], solution[i][1])
                else:
                    temp += "NOT(%s = 0bin%s) OR " % (solution[i][0], solution[i][1])
            exhaust += temp
        return exhaust
    
    def _parse_result(self, result_file, current_active):
        """解析求解结果"""
        with open(result_file, "r") as f:
            data_list = f.read()
        
        data = data_list.replace("ASSERT( ", "").replace(" );", "").replace("\nInvalid.", "").split("\n")
        for line in data:
            if "active" in line:
                temp = line.split(" = ")
                if '0x' in temp[1]:
                    return int(temp[1], 16)
                elif '0b' in temp[1]:
                    return int(temp[1], 2)
        return current_active
    
    def _read_differential_pattern(self, spans_step, start_step, result_file, number):
        """读取差分模式"""
        result = []
        data_list = open(result_file, "r").read()
        data = data_list.replace("ASSERT( ", "").replace(" );", "").replace("\nInvalid.", "").split("\n")
        
        W = []
        for i in range(start_step, start_step + spans_step):
            W.append("W_%s" % str(i))
        
        W_value = []
        for i in range(len(W)):
            for line in data:
                if W[i] in line and "ConditionNum" not in line:
                    temp = line.split(" = ")
                    if '0bin' in temp[1]:
                        value = temp[1].replace("0bin", "").strip()
                    elif '0x' in temp[1]:
                        value = bin(int(temp[1], 16))[2:].zfill(1)
                    else:
                        value = temp[1].strip()
                    W_value.append([W[i], value])
        
        # 保存到结果目录
        file_path = f"{self.result_dir}{spans_step}_{start_step}_W_value_{number}.txt"
        with open(file_path, "w") as f:
            for item in W_value:
                f.write(f"{item[0]} = {item[1]}\n")
        
        return W_value
    
    def _solver(self, start_step, spans_step, declare, constraints):
        """执行求解"""
        number = 0
        W_value = []
        flag = 0
        
        constrain = "".join(constraints)
        variable = "".join(declare)
        query = '\n' + 'QUERY FALSE;\nCOUNTEREXAMPLE;'
        
        initial_bound = 19
        active = initial_bound
        
        while True:
            file_name = f"find_local_collision_pattern_{self.attack_step}_{spans_step}_{start_step}.cvc"
            with open(file_name, "w") as file_write:
                obj = self._obj_value(active - 1, start_step, spans_step, declare)
                file_write.write(variable)
                file_write.write(constrain)
                file_write.write(obj)
                if flag == 1:
                    exh = self._exhaust_solution(W_value)
                    file_write.write(exh)
                file_write.write(query)
            
            stp_parameters = ["stp", file_name, "--cryptominisat", "--threads", "32"]
            try:
                R = subprocess.check_output(stp_parameters)
                
                if "Valid.\n" != R.decode():
                    # 找到解
                    old_name = f"local_collision_pattern_{self.attack_step}_{spans_step}_{start_step}_{active - 1}.out"
                    with open(old_name, "w") as file:
                        file.write(R.decode())
                    
                    # 解析结果
                    active = self._parse_result(old_name, active)
                    print(f"The number is: {active} satisfy, the {number} solution")
                    
                    # 保存结果
                    if flag == 1:
                        W_value_temp = self._read_differential_pattern(
                            spans_step, start_step, 
                            f"local_collision_pattern_{self.attack_step}_{spans_step}_{start_step}_{active}.out",
                            number
                        )
                        number += 1
                        active += 1
                        W_value.append(W_value_temp)
                
                elif "Valid.\n" == R.decode() and active == initial_bound:
                    print(f"attackStep: {self.attack_step}, spansStep: {spans_step}, startStep: {start_step}, no solution!!!")
                    return None
                else:
                    if number == 0:
                        W_value_temp = self._read_differential_pattern(
                            spans_step, start_step,
                            f"local_collision_pattern_{self.attack_step}_{spans_step}_{start_step}_{active}.out",
                            number
                        )
                        W_value.append(W_value_temp)
                        active += 1
                        number += 1
                        flag = 1
                    else:
                        break
            except Exception as e:
                print(f"求解过程出错: {str(e)}")
                break
        
        return {
            "attack_step": self.attack_step,
            "spans_step": spans_step,
            "start_step": start_step,
            "solutions": W_value
        }
    
    def _cleanup_files(self, spans_step, start_step):
        """清理临时文件"""
        cvc_files = glob.glob(f"find_local_collision_pattern_{self.attack_step}_{spans_step}_{start_step}.cvc")
        for file in cvc_files:
            try:
                os.remove(file)
            except:
                pass
        
        out_files = glob.glob(f"local_collision_pattern_{self.attack_step}_{spans_step}_{start_step}_*.out")
        for file in out_files:
            try:
                os.remove(file)
            except:
                pass


class SHA256CollisionVerify:
    """
    SHA-256 37步压缩函数碰撞验证器

    说明：
    - 不执行差分路径搜索
    - 不调用 STP / CryptoMiniSat
    - 只编译并运行内嵌的 C++ 37步验证代码
    - 结果保存到 backend/results/collision_pairs/
    """

    CPP_SOURCE = r'''
/*
 * SHA-256 37-Step Compression Function
 *
 * Purpose:
 *    This code implements a 37-step SHA-256 compression function. 
 *    It computes hash values for two 16-word message blocks to verify whether a collision occurs.
 *
 * Dependencies:
 *    - Standard C++ libraries: <iostream>, <iomanip>, <vector>
 *
 * Compilation:
 *    Use any C++11 (or later) compatible compiler. For example:
 *        g++ -std=c++11 -o sha37 sha-256-37-trail-verification.cpp
 *
 * Running:
 *    ./sha37
 *    The program will output the hash values of the two predefined 16-word message blocks.
 *    You can modify the message blocks or initial hash values in main() for different tests.
 *
 */


#include <iomanip>
#include <iostream>
#include <stdint.h>
#include <vector>

using namespace std;

const uint32_t K[] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

std::vector<uint32_t> H;

uint32_t W[64];

std::vector<uint32_t> hash_block(8);

uint32_t a, b, c, d, e, f, g, h;

uint32_t T1, T2;

const void init_hash(uint32_t h0[])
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

const uint32_t ROTR(const uint32_t &n, const uint32_t &x)
{
    return (x >> n) | (x << (32 - n));
}

const uint32_t SHR(const uint32_t &n, const uint32_t &x)
{
    return x >> n;
}

const uint32_t Ch(const uint32_t &x, const uint32_t &y, const uint32_t &z)
{
    return (x & y) ^ (~x & z);
}

const uint32_t Maj(const uint32_t &x, const uint32_t &y, const uint32_t &z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}

const uint32_t lsigma0(const uint32_t &x)
{
    return ROTR(2, x) ^ ROTR(13, x) ^ ROTR(22, x);
}

const uint32_t lsigma1(const uint32_t &x)
{
    return ROTR(6, x) ^ ROTR(11, x) ^ ROTR(25, x);
}

const uint32_t ssigma0(const uint32_t &x)
{
    return ROTR(7, x) ^ ROTR(18, x) ^ SHR(3, x);
}

const uint32_t ssigma1(const uint32_t &x)
{
    return ROTR(17, x) ^ ROTR(19, x) ^ SHR(10, x);
}

const void compute_hash(std::vector<uint32_t> M)
{
    for (int t = 0; t <= 15; ++t)
        W[t] = M[t]; // M^i in spec
    for (int t = 16; t <= 63; ++t)
        W[t] = ssigma1(W[t - 2]) + W[t - 7] + ssigma0(W[t - 15]) + W[t - 16];

    // Initialise
    a = H[0];
    b = H[1];
    c = H[2];
    d = H[3];
    e = H[4];
    f = H[5];
    g = H[6];
    h = H[7];

    // Step function: 37 step
    for (int t = 0; t <= 36; ++t)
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

    // Finalization
    hash_block[0] = a + H[0];
    hash_block[1] = b + H[1];
    hash_block[2] = c + H[2];
    hash_block[3] = d + H[3];
    hash_block[4] = e + H[4];
    hash_block[5] = f + H[5];
    hash_block[6] = g + H[6];
    hash_block[7] = h + H[7];
}


const void output_hash()
{
    for (int i = 0; i < 8; ++i)
        std::cout << std::hex << std::setw(8) << std::setfill('0') << hash_block[i] << " ";
    std::cout << std::endl;
}

int main()
{
    uint32_t h0[] = {0xf4252be, 0xe2d5d87a, 0x56b40fde, 0x6ab7e678, 0x3dfb0dcf, 0x6ac73c9d, 0x587ec5f5, 0x67bbd7dc};
    
    std::vector<uint32_t> W0;
    W0.push_back(0x5a69a8e4);
    W0.push_back(0x45ff466e);
    W0.push_back(0xafec8126);
    W0.push_back(0x2d74afe7);
    W0.push_back(0x54780c76);
    W0.push_back(0x94b9dae7);
    W0.push_back(0x675ce76b);
    W0.push_back(0x107ffeb9);
    W0.push_back(0xbe7baa67);
    W0.push_back(0x2653bae8);
    W0.push_back(0x45b576c8);
    W0.push_back(0xde40fc1);
    W0.push_back(0x2d9ea187);
    W0.push_back(0x26b93c1b);
    W0.push_back(0x31f1ac39);
    W0.push_back(0x24de0094);

    init_hash(h0);
    compute_hash(W0);
    output_hash();

    std::vector<uint32_t> W1;

    W1.push_back(0x5a69a8e4);
    W1.push_back(0x45ff466e);
    W1.push_back(0xafec8126);
    W1.push_back(0x2d74afe7);
    W1.push_back(0x54780c76);
    W1.push_back(0x94b9dae7);
    W1.push_back(0x873ee7a6);
    W1.push_back(0x108002b9);
    W1.push_back(0xbe7baa67);
    W1.push_back(0x28d3bae9);
    W1.push_back(0x45b576c8);
    W1.push_back(0xde40fc1);
    W1.push_back(0x2d9ea187);
    W1.push_back(0x26b93c1b);
    W1.push_back(0x31f1a839);
    W1.push_back(0x24de0094);

    init_hash(h0);
    compute_hash(W1);
    output_hash();
}


// // last 32 bits of h0 are fixed to 0
// uint32_t h0[] = {0x5ba8176b, 0x8dd73e67, 0xad0461df, 0x589e6a66, 0x6f9f2a, 0x4946c6e5, 0x2c3dc72c, 0x00000000};

// std::vector<uint32_t> W0;
// W0.push_back(0x839bb15d);
// W0.push_back(0x8ea0ec28);
// W0.push_back(0xd1bec27);
// W0.push_back(0x3bce7423);
// W0.push_back(0x42610e72);
// W0.push_back(0xf2bbc354);
// W0.push_back(0x72499d49);
// W0.push_back(0x7ffeb8);
// W0.push_back(0x67efebed);
// W0.push_back(0xb70db9b8);
// W0.push_back(0xf511aacc);
// W0.push_back(0x941c0fa1);
// W0.push_back(0x2c9ea187);
// W0.push_back(0x3cf93c1b);
// W0.push_back(0x31f1ac39);
// W0.push_back(0x24de0094);

// init_hash(h0);
// compute_hash(W0);
// output_hash();

// std::vector<uint32_t> W1;
// W1.push_back(0x839bb15d);
// W1.push_back(0x8ea0ec28);
// W1.push_back(0xd1bec27);
// W1.push_back(0x3bce7423);
// W1.push_back(0x42610e72);
// W1.push_back(0xf2bbc354);
// W1.push_back(0x922b9d84);
// W1.push_back(0x8002b8);
// W1.push_back(0x67efebed);
// W1.push_back(0xb98db9b9);
// W1.push_back(0xf511aacc);
// W1.push_back(0x941c0fa1);
// W1.push_back(0x2c9ea187);
// W1.push_back(0x3cf93c1b);
// W1.push_back(0x31f1a839);
// W1.push_back(0x24de0094);

// init_hash(h0);
// compute_hash(W1);
// output_hash();
'''

    def __init__(self, steps=37):
        if steps != 37:
            raise_error(f"SHA-256碰撞验证仅支持37步，当前指定为{steps}步")

        self.steps = steps
        self.system = platform.system()

        # sha256_search.py 位于 backend/modules/
        # 因此上一级目录就是 backend/
        self.backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

        self.tool_dir = os.path.join(self.backend_dir, "tools", "sha256")
        self.result_dir = os.path.join(self.backend_dir, "results", "collision_pairs")

        self.cpp_file = os.path.join(self.tool_dir, "sha256_37step_verify.cpp")
        self.exe_file = os.path.join(
            self.tool_dir,
            "sha256_37step_verify.exe" if self.system == "Windows" else "sha256_37step_verify"
        )

        os.makedirs(self.tool_dir, exist_ok=True)
        os.makedirs(self.result_dir, exist_ok=True)

    def _compile(self):
        """
        写出并编译 C++ 验证程序
        """
        with open(self.cpp_file, "w", encoding="utf-8") as f:
            f.write(self.CPP_SOURCE)

        if os.path.exists(self.exe_file):
            try:
                os.remove(self.exe_file)
            except OSError:
                pass

        compile_cmd = [
            "g++",
            "-O3",
            "-std=c++11",
            "-o",
            self.exe_file,
            self.cpp_file
        ]

        try:
            subprocess.run(
                compile_cmd,
                capture_output=True,
                text=True,
                check=True
            )
        except FileNotFoundError:
            raise_error("未找到 g++ 编译器，请先安装 MinGW / MSYS2 / GCC，并确认 g++ 已加入 PATH")
        except subprocess.CalledProcessError as e:
            raise_error(
                "SHA-256 37步 C++ 验证代码编译失败：\n"
                f"{e.stderr}"
            )

    def _parse_hash_lines(self, output: str):
        """
        从 C++ stdout 中提取两行 8 个 32-bit word 的 hash 输出
        """
        hash_line_pattern = re.compile(
            r"^(?:[0-9a-fA-F]{8}\s+){7}[0-9a-fA-F]{8}\s*$"
        )

        lines = []
        for line in output.splitlines():
            stripped = line.strip()
            if hash_line_pattern.match(stripped):
                normalized = " ".join(stripped.split()).lower()
                lines.append(normalized)

        return lines

    def verify(self):
        """
        执行 SHA-256 37步碰撞验证
        """
        print("\n" + "=" * 60)
        print("SHA-256 37步压缩函数碰撞验证")
        print("=" * 60)
        print("说明：直接调用内嵌 C++ 程序验证固定 W0/W1 是否产生相同37步压缩输出\n")

        self._compile()

        try:
            run_result = subprocess.run(
                [self.exe_file],
                capture_output=True,
                text=True,
                timeout=30,
                cwd=self.tool_dir
            )
        except subprocess.TimeoutExpired:
            raise_error("SHA-256 37步 C++ 验证程序执行超时")
        except Exception as e:
            raise_error(f"SHA-256 37步验证程序执行失败: {str(e)}")

        stdout = run_result.stdout or ""
        stderr = run_result.stderr or ""

        hash_lines = self._parse_hash_lines(stdout)

        hash1 = hash_lines[0] if len(hash_lines) >= 1 else ""
        hash2 = hash_lines[1] if len(hash_lines) >= 2 else ""

        verification_success = bool(hash1 and hash2 and hash1 == hash2)

        timestamp = time.strftime("%Y%m%d_%H%M%S")
        result_filename = f"sha256_37step_collision_verify_{timestamp}.txt"
        result_path = os.path.join(self.result_dir, result_filename)

        with open(result_path, "w", encoding="utf-8") as f:
            f.write("SHA-256 37步压缩函数碰撞验证结果\n")
            f.write("=" * 60 + "\n")
            f.write(f"验证时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("算法: SHA-256\n")
            f.write("步数: 37\n")
            f.write("类型: Reduced-round SHA-256 compression collision verification\n\n")

            f.write("C++ 程序 stdout:\n")
            f.write(stdout)
            f.write("\n")

            if stderr:
                f.write("\nC++ 程序 stderr:\n")
                f.write(stderr)
                f.write("\n")

            f.write("\n" + "=" * 60 + "\n")
            f.write("哈希对比结果:\n")
            f.write(f"第一组消息37步压缩输出: {hash1}\n")
            f.write(f"第二组消息37步压缩输出: {hash2}\n")

            if verification_success:
                f.write("\n[✓] 验证成功：两组消息产生相同的 SHA-256 37步压缩输出。\n")
            else:
                f.write("\n[✗] 验证失败：两组消息输出不一致，或未能解析到两行 hash 输出。\n")

        rel_result_file = os.path.relpath(result_path, self.backend_dir).replace("\\", "/")

        if verification_success:
            message = "SHA-256 37步压缩函数碰撞验证成功"
        else:
            message = "SHA-256 37步压缩函数碰撞验证失败"

        print(f"\n[+] 验证结果文件已保存至: {result_path}")
        print(f"[+] 验证状态: {'成功' if verification_success else '失败'}")

        return {
            "success": verification_success,
            "mode": "collision_verify",
            "algorithm": "SHA-256",
            "steps": 37,
            "verification_success": verification_success,
            "hash1": hash1,
            "hash2": hash2,
            "result_file": rel_result_file,
            "result_path": result_path,
            "collision_profile": {
                "hash_equal": verification_success,
                "collision_type": "37-step reduced-round SHA-256 compression collision",
                "rounds": 37,
                "hash1": hash1,
                "hash2": hash2
            },
            "message": message
        }



def run_sha256_attack(choice):
    """
    SHA-256攻击主入口函数，供main.py调用。

    可用选项：
        '1' - 31步差分路径搜索
        '2' - 37步压缩函数碰撞验证
        '3' - CDF模式
        '4' - 31步Correct验证
        '5' - 37步差分路径搜索
        '6' - 37步局部碰撞搜索

    注意：36步差分路径搜索已禁用。当前平台没有可与参考文献严格对照的36步搜索模型；
    为避免输出错误的“最优条件数”，不再保留36步入口。
    """
    print("\n" + "="*60)
    print("  SHA-256 差分路径搜索与碰撞验证模块")
    print("  说明：SHA-256输出的 pro/最优条件数不是汉明重量")
    print("="*60)

    if choice == '1':
        print("\n[31步差分路径搜索]")
        print("说明：31步搜索保留原有集成逻辑；输出字段统一记为条件数/目标值。\n")
        searcher = SHA256Search(steps=31)
        found, condition_count, path = searcher.search()
        if found:
            print(f"\n[+] 31步搜索成功！条件数/目标值: {condition_count}")
        else:
            print("\n[-] 31步搜索未找到解")

    elif choice == '2':
        print("\n[37步压缩函数碰撞验证]")
        print("说明：直接调用内嵌 C++ 程序验证固定 W0/W1 的37步压缩输出\n")
        verifier = SHA256CollisionVerify(steps=37)
        result = verifier.verify()
        print(result.get("message", "SHA-256 37步验证完成"))

    elif choice == '3':
        print("\n切换到CDF模式，使用通用搜索...")
        return "CDF_MODE"

    elif choice == '4':
        print("\n[31步Correct验证]")
        print("说明：直接运行correct模型进行31步验证")
        print("使用预设的差分路径约束\n")
        searcher = SHA256Search(steps=31)
        searcher.run_correct_only()

    elif choice == '5':
        print("\n[37步差分路径搜索]")
        print("说明：基于已核验开源脚本参数的37步差分路径搜索；输出指标为最优条件数 pro，不是汉明重量。\n")
        searcher = SHA256Search(steps=37)
        found, condition_count, path = searcher.search()
        if found:
            print(f"\n[+] 37步搜索成功！最优条件数: {condition_count}")
        else:
            print("\n[-] 37步搜索未找到解")

    elif choice == '6':
        print("\n[37步局部碰撞搜索]")
        print("说明：自动搜索37步局部碰撞模式；该功能不等同于36步差分路径搜索。")
        print("遍历spansStep(14-24)和startStep(5-9)的组合\n")
        searcher = SHA256LocalCollisionSearch(attack_step=37)
        results = searcher.search()
        print(f"\n[+] 搜索完成，找到 {len(results)} 种有效模式")
        for r in results:
            print(f"    - spansStep={r['spans_step']}, startStep={r['start_step']}")

    elif choice == '36':
        print("\n[!] SHA-256 36步差分路径搜索已禁用：当前集成模型无法证明与参考文献36步搜索严格一致。")
        print("    请使用 31步或37步搜索，或补充可核验的36步原始搜索脚本后再启用。")

    else:
        print(f"\n[!] 无效选项: {choice}")
        print("可用选项: 1-31步, 2-碰撞验证, 3-CDF, 4-31步correct, 5-37步, 6-37步局部碰撞")


# 如果直接运行此文件，执行测试
if __name__ == '__main__':
    # 测试31步搜索
    searcher = SHA256Search(steps=31)
    searcher.search()
