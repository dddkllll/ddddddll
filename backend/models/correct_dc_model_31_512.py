import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import subprocess
from models.unit_function_512 import *


class FunctionModel:
    def __init__(self, init_HW, steps, bounds, message_bound, message_differential, op0, op1, op2, op3, op4, op5, op6,
                 op7):
        self._obj_value = init_HW

        self._end_step = bounds
        self._start_step = steps
        self._message_bound = message_bound
        self._message_differential = message_differential
        self._block_size = 64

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

    def save_variable(self, s):
        temp = s + ": BITVECTOR(1);\n"
        if temp not in self._declare:
            self._declare.append(temp)
        return s

    def check_assign(self, s):
        if s not in self._declare:
            self._declare.append(s)

    def assign_value(self):
        for i in range(self._message_bound):
            if i not in self._message_differential:
                for j in range(self._block_size):
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wv_" + str(i) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wd_" + str(i) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
        temp = "ASSERT BVGT(BVPLUS(10,"
        for i in range(len(self._message_differential)):
            print(self._message_differential[i])
            for j in range(self._block_size):
                if len(self._message_differential) - 1 == i and j == self._block_size - 1:
                    temp += "0bin000000000@%s), 0bin%s);\n" % (
                        self.save_variable(
                            "wv_" + str(self._message_differential[i]) + "_" + str(self._block_size - 1 - j)),
                        bin(1)[2:].zfill(10))
                else:
                    temp += "0bin000000000@%s," % (
                        self.save_variable(
                            "wd_" + str(self._message_differential[i]) + "_" + str(self._block_size - 1 - j)))
        self._constraints.append(temp)

        for step in range(self._start_step - 4, self._start_step):
            for i in range(self._block_size):
                temp = "ASSERT xv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT xd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT yv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT yd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                self._constraints.append(temp)
        for step in range(self._end_step - 8, self._end_step):
            for i in range(self._block_size):
                temp = "ASSERT xv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT xd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                self._constraints.append(temp)
        for step in range(self._end_step - 4, self._end_step):
            for i in range(self._block_size):
                temp = "ASSERT yv_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                temp += "ASSERT yd_" + str(step) + "_" + str(i) + " = 0bin0;\n"
                self._constraints.append(temp)
        aa = []
        for i in range(len(aa)):
            for j in range(len(aa[i])):
                if aa[i][j] == "=":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("xv_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("xd_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif aa[i][j] == "u":
                    temp = "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("xv_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("xd_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif aa[i][j] == "n":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("xv_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("xd_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
        aa = ["=n======nunnu==u=u=========u==uu=n=u========nnn====n=====u=u====",
              "===============================================================u",
              "========================n=======================================",
              "============u===========nu============n======================nuu"]
        for i in range(len(aa)):
            for j in range(len(aa[i])):
                if aa[i][j] == "=":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("xv_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("xd_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif aa[i][j] == "u":
                    temp = "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("xv_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("xd_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif aa[i][j] == "n":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("xv_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("xd_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
        ee = ["u=uu==u=n=nuu====nnu==uu=un=uu=u===un======nu=uu=n=======nn=uu=u",
              "==============u======u=n==n======n=====n==nu=un=n=n=====n=======",
              "==n===================unn=====u=====u=u=========================",
              "================u========n============n====u=========n=======nuu",
              "==u=======un==n=nn========u==un====unnn=n==n=========u==u=======",
              "============n============u============u========================u",
              "================================================================",
              "============u============n============n========================n"]
        for i in range(len(ee)):
            for j in range(len(ee[i])):
                if ee[i][j] == "=":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("yv_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("yd_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif ee[i][j] == "u":
                    temp = "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("yv_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("yd_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif ee[i][j] == "n":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("yv_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("yd_" + str(i + 7) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)

        ss = ["==n======n=====un======u=====u=nunnnnu======u=====nn=======u====",
              "n=u======u======n======n====un=============n====uu===u=u=nuuuuu=",
              "=u=============n============u====u==unn==n====u=======n========u",
              "n=====nu=====u=====nu=====n======u=====u======u=================",
              "============u============n============n========================n",
              "================================================================",
              "================================================================",
              "================================================================",
              "================================================================",
              "================================================================",
              "================================================================",
              "=======unnnnn====nuuuuuuuu=======nuuuuu================nuuuuuuuu",
              "================================================================",
              "============n============u============u========================u"]
        for i in range(len(ss)):
            for j in range(len(ss[i])):
                if ss[i][j] == "=":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wv_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wd_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif ss[i][j] == "u":
                    temp = "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("wv_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("wd_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)
                elif ss[i][j] == "n":
                    temp = "ASSERT %s = 0bin0;\n" % (
                        self.save_variable("wv_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    temp += "ASSERT %s = 0bin1;\n" % (
                        self.save_variable("wd_" + str(i + 5) + "_" + str(self._block_size - 1 - j)))
                    self._constraints.append(temp)

    def main(self):
        for i in range(self._start_step, self._end_step):
            variable_e, constrain_e = sha_e(self._block_size, self._op0[i], self._op1[i], self._op2[i], i)
            self._constraints.append("".join(constrain_e))
            for var in variable_e:
                self.check_assign(var)
            variable_a, constrain_a = sha_a(self._block_size, self._op3[i], self._op4[i], self._op5[i], i)
            self._constraints.append("".join(constrain_a))
            for var in variable_a:
                self.check_assign(var)
            if self._op7[i] == 1:
                variable, constrain = sha2_value(self._block_size, "IF", "MAJ", i)
                self._constraints.append("".join(constrain))
                for var in variable:
                    self.check_assign(var)

        for i in range(self._message_bound):
            if i > 15:
                variable_w, constrain_w = message_expand(self._block_size, self._op6[i], i)
                self._constraints.append("".join(constrain_w))
                for var in variable_w:
                    self.check_assign(var)

    def obj_value(self, obj):
        temp = "ASSERT BVPLUS(10,"
        for i in range(self._start_step, self._end_step):
            for j in range(self._block_size):
                if i == self._end_step - 1 and j == self._block_size - 1:
                    temp += "0bin000000000@%s) = 0bin%s;\n" % ("yd_" + str(i) + "_" + str(j), bin(obj)[2:].zfill(10))
                else:
                    temp += "0bin000000000@%s," % ("yd_" + str(i) + "_" + str(j))
        return temp

    def solver(self):
        self.main()
        self.assign_value()
        constrain = "".join(self._constraints)
        variable = "".join(self._declare)
        query = '\n' + 'QUERY FALSE;\nCOUNTEREXAMPLE;'
        kk = -1
        for obj_val in range(self._obj_value, -1, -1):
            file_write = open("find_dc_model.cvc", "w")
            obj = self.obj_value(obj_val)
            file_write.write(variable)
            file_write.write(constrain)
            # file_write.write(obj)
            file_write.write(query)
            file_write.close()
            print("start solver")
            import os
            stp_dir = os.path.join(os.path.dirname(__file__), "..", "bin")
            stp_parameters = [os.path.join(stp_dir, "stp.exe"), "find_dc_model.cvc", "--cryptominisat", "--threads", "26"]
            R = subprocess.check_output(stp_parameters)
            if "Valid.\n" != R.decode():
                file = open("res2_dc_solution_" + str(obj_val) + ".out", "w")
                file.write(R.decode())
                file.close()
                print("The number of HW in a differential characteristic is %s: valid" % obj_val)
                kk = obj_val

            else:
                print("The number of HW in a differential characteristic is %s: invalid" % obj_val)
                break
        if kk != -1:
            for temp in read_differential_characteristic(self._block_size,
                                                         "res2_dc_solution_" + str(kk) + ".out",
                                                         self._message_bound):
                for tt in temp:
                    print(tt)


if __name__ == '__main__':
    start_step = 5
    end_step = 19
    message_bound = 31
    init_HW = 60
    message_differential = [5, 6, 7, 8, 9, 16, 18]
    op0 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    op1 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    op2 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    op3 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    op4 = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    op5 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    op6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    op7 = [0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    FunctionModel(init_HW, start_step, end_step, message_bound, message_differential, op0, op1, op2, op3, op4, op5, op6,
                  op7).solver()