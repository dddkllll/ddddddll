# models/find_dc_model_37_256.py

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import subprocess
from models.unit_function_256_v2 import *


class FunctionModel:
    """
    SHA-256 37步差分路径搜索模型
    基于 holistic Boolean-function models
    """
    
    def __init__(self, steps, bounds, message_bound, message_differential, 
                 op0, op1, op2, op3, op4, op5, op6, op7, op8, op9):
        """参数与36步模型相同"""
        self._end_step = bounds
        self._start_step = steps
        self._message_bound = message_bound
        self._message_differential = message_differential
        self._block_size = 32

        self._declare = []
        self._constraints = []

        self._op0 = op0
        self._op1 = op1
        self._op2 = op2
        self._op3 = op3
        self._op4 = op4
        self._op5 = op5
        self._op6 = op6
        self._op7 = op7
        self._op8 = op8
        self._op9 = op9

    # save_variable, check_assign, assign_value, main, obj_value, solver 方法与36步模型完全相同
    # 只需修改 __name__ == '__main__' 部分的参数
    
    def save_variable(self, s):
        temp = s + ": BITVECTOR(1);\n"
        if temp not in self._declare:
            self._declare.append(temp)
        return s

    def check_assign(self, s):
        if s not in self._declare:
            self._declare.append(s)

    def assign_value(self):
        """设置约束条件"""
        # 1. 非差分消息字设为0
        for i in range(self._message_bound):
            if i not in self._message_differential:
                for j in range(self._block_size):
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wv_" + str(i) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wd_" + str(i) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)

        # 2. 差分消息字非零约束
        temp = "ASSERT BVGE(BVPLUS(10,"
        for i in range(len(self._message_differential)):
            print(self._message_differential[i])
            for j in range(self._block_size):
                if len(self._message_differential) - 1 == i and j == self._block_size - 1:
                    temp += "0bin000000000@%s), 0bin%s);\n" % (
                        self.save_variable(
                            "wd_" + str(self._message_differential[i]) + "_" + str(self._block_size - 1 - j)),
                        bin(1)[2:].zfill(10))
                else:
                    temp += "0bin000000000@%s," % (
                        self.save_variable(
                            "wd_" + str(self._message_differential[i]) + "_" + str(self._block_size - 1 - j)))
        self._constraints.append(temp)

        # 3. 初始步骤设为0
        for step in range(self._start_step - 4, self._start_step):
            for i in range(self._block_size):
                temp = "ASSERT xv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT xd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT yv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT yd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                self._constraints.append(temp)

        # 4. 最终步骤A设为0
        for step in range(self._end_step - 8, self._end_step):
            for i in range(self._block_size):
                temp = "ASSERT xv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT xd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                self._constraints.append(temp)

        # 5. 最终步骤E设为0
        for step in range(self._end_step - 4, self._end_step):
            for i in range(self._block_size):
                temp = "ASSERT yv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT yd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                self._constraints.append(temp)

        # 6. W22和W23的最小汉明权重为4
        message_set = [22, 23]
        temp = "ASSERT BVPLUS(10,"
        for i in range(len(message_set)):
            for j in range(32):
                if i == len(message_set) - 1 and j == 31:
                    temp += "0bin000000000@%s) = 0bin%s;\n" % ("wd_" + str(message_set[i]) + "_" + str(j), bin(4)[2:].zfill(10))
                else:
                    temp += "0bin000000000@%s," % ("wd_" + str(message_set[i]) + "_" + str(j))
        self._constraints.append(temp)

        # 7. 选定消息字的最小汉明权重为35
        message_set = [6, 7, 9, 14, 22, 23]
        temp = "ASSERT BVPLUS(10,"
        for i in range(len(message_set)):
            for j in range(32):
                if i == len(message_set) - 1 and j == 31:
                    temp += "0bin000000000@%s) = 0bin%s;\n" % ("wd_" + str(message_set[i]) + "_" + str(j), bin(35)[2:].zfill(10))
                else:
                    temp += "0bin000000000@%s," % ("wd_" + str(message_set[i]) + "_" + str(j))
        self._constraints.append(temp)

    def main(self):
        """构建主约束模型"""
        for i in range(self._start_step, self._end_step):
            variable_e, constrain_e = sha_e(self._block_size, self._op0[i], self._op1[i], self._op2[i], i)
            self._constraints.append("".join(constrain_e))
            for var in variable_e:
                self.check_assign(var)
            
            variable_a, constrain_a = sha_a(self._block_size, self._op3[i], self._op4[i], self._op5[i], i)
            self._constraints.append("".join(constrain_a))
            for var in variable_a:
                self.check_assign(var)

            if self._op9[i]:
                variable, constrain = sha2_value(32, "IF", "MAJ", i)
                self._constraints.append("".join(constrain))
                for var in variable:
                    self.check_assign(var)
                if i > 15:
                    variable, constrain = message_expand_value(32, i)
                    self._constraints.append("".join(constrain))
                    for var in variable:
                        self.check_assign(var)

        for i in range(self._message_bound):
            if i > 15:
                variable_w, constrain_w = message_expand(self._block_size, self._op6[i], self._op7[i], self._op8[i], i)
                self._constraints.append("".join(constrain_w))
                for var in variable_w:
                    self.check_assign(var)

    def obj_value(self, object_value):
        """构建目标函数"""
        obj = "pro: BITVECTOR(10);\n"
        obj += "ASSERT pro = BVPLUS(10,"

        for i in range(17, self._end_step):
            for j in range(32):
                obj += "0bin000000000@%s," % ("ned_xor_" + str(i) + "_" + str(j))

        for i in range(17, self._end_step):
            if self._op1[i] == 1:
                for j in range(32):
                    obj += "0bin000000000@%s," % ("nev_if_" + str(i) + "_" + str(j))
                    obj += "0bin000000000@%s," % ("ned_if_" + str(i) + "_" + str(j))
            elif self._op1[i] == 2 or self._op1[i] == 3:
                for j in range(32):
                    obj += "0bin000000000@%s," % ("ned_if_" + str(i) + "_" + str(j))

        for i in range(16, self._end_step - 4):
            for j in range(32):
                if i == self._end_step - 5 and j == 31:
                    obj += "0bin000000000@%s);\n" % ("yd_" + str(i) + "_" + str(j))
                else:
                    obj += "0bin000000000@%s," % ("yd_" + str(i) + "_" + str(j))

        obj += "ASSERT BVLE(pro, 0bin%s);\n" % bin(object_value)[2:].zfill(10)
        return obj

    def solver(self):
        """执行求解器"""
        self.main()
        self.assign_value()
        constrain = "".join(self._constraints)
        variable = "".join(self._declare)
        query = '\n' + 'QUERY FALSE;\nCOUNTEREXAMPLE;'

        pro = 97
        while True:
            print("Number of conditions in the differential trail: %s" % (pro - 1))
            file_write = open("find_dc_model.cvc", "w")
            obj = self.obj_value(pro - 1)
            file_write.write(variable)
            file_write.write(constrain)
            file_write.write(obj)
            file_write.write(query)
            file_write.close()
            stp_parameters = ["stp", "find_dc_model.cvc", "--cryptominisat", "--threads", "56"]
            R = subprocess.check_output(stp_parameters)
            if "Valid.\n" != R.decode():
                old_name = "res2_dc_solution_" + str(pro - 1) + ".out"
                file = open("res2_dc_solution_" + str(pro - 1) + ".out", "w")
                file.write(R.decode())
                file.close()
                data_list = open("res2_dc_solution_" + str(pro - 1) + ".out", "r").read()
                data = data_list.replace("ASSERT( ", "").replace(" );", "").replace("\nInvalid.", "").split("\n")
                for i in data:
                    if "pro" in i:
                        temp = i.split(" = ")
                        if '0x' in temp[1]:
                            pro = int(temp[1], 16)
                        elif '0b' in temp[1]:
                            pro = int(temp[1], 2)
                print("Number of conditions in the differential trail: %s satisfied" % pro)
                os.rename(old_name, "res2_dc_solution_" + str(pro) + ".out")
            else:
                print("Number of conditions in the differential trail: %s not satisfied" % (pro - 1))
                break

        for temp in read_differential_characteristic(self._block_size, "res2_dc_solution_" + str(pro) + ".out", self._message_bound):
            print(temp)


if __name__ == '__main__':
    # 37步参数配置
    start_step = 6
    end_step = 24
    message_bound = 37
    message_differential = [6, 7, 9, 14, 22, 23]
    
    # op0: sha_e: Sigma1
    op0 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op1: sha_e: IF
    op1 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 2, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op2: sha_e扩展模式
    op2 = [0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op3: sha_a: Sigma0
    op3 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op4: sha_a: MAJ
    op4 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op5: sha_a扩展模式
    op5 = [0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op6: W: sigma1
    op6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op7: W: sigma0
    op7 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op8: W扩展模式
    op8 = [0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    # op9: 值转换模型
    op9 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    
    FunctionModel(start_step, end_step, message_bound, message_differential, 
                  op0, op1, op2, op3, op4, op5, op6, op7, op8, op9).solver()