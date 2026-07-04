# -*- coding: utf-8 -*-
"""
RIPEMD-160 差分路径搜索封装模块
用于集成到主平台，调用STP求解器
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import subprocess
from core import SAT_util
from utils.error_handler import raise_error


class RIPEMD160Search:
    def __init__(self, branch='right'):
        """
        初始化RIPEMD-160搜索器
        :param branch: 'left' 或 'right'
        """
        self.branch = branch
        self.temp_cvc = SAT_util.SAT_tmp_folder + f"ripemd160_{branch}_temp.cvc"
        self.model = None
        
    def search(self, start_step, bounds_rounds):
        """
        执行差分路径搜索
        :param start_step: 起始步数（通常是5）
        :param bounds_rounds: 总轮数（左分支18，右分支22）
        :return: 是否找到解
        """
        # 导入对应分支模型
        if self.branch == 'left':
            from .ripemd160_left import LeftBranchModel as Model
            search_range = range(45, 70)  # 左分支：从45增加到70
            step_inc = "递增"
        else:
            from .ripemd160_right import RightBranchModel as Model
            search_range = range(60, -1, -1)  # 右分支：从60递减到0
            step_inc = "递减"
            
        print(f"\n开始RIPEMD-160 {self.branch}分支搜索（{bounds_rounds}步）")
        print(f"搜索范围：差分个数 {step_inc} {list(search_range)[0]}→{list(search_range)[-1]}")
        
        model = Model(start_step, bounds_rounds)
        
        # 生成基础约束（main和assign_value）
        model.main()
        model.assign_value()
        
        # 获取基础约束内容
        base_constrain = "".join(model._constraints)
        base_assign = "".join(model._assign)
        base_variable = "".join(model._declare)
        query = '\nQUERY FALSE;\nCOUNTEREXAMPLE;'
        
        found = False
        final_diff_count = None
        
        # 遍历搜索差分权重
        for diff_count in search_range:
            print(f"\n尝试差分路线中差分的个数为: {diff_count}")
            
            # 生成目标函数（使用模型的Object方法）
            obj = model.Object(diff_count)
            
            # 写入CVC文件
            cvc_content = base_variable + base_constrain + base_assign + obj + query
            with open(self.temp_cvc, "w", encoding="utf-8") as f:
                f.write(cvc_content)
            
            # 调用STP求解器
            try:
                cmd = [SAT_util.stp_cmd, self.temp_cvc, "--cryptominisat", "--threads", "16"]
                print(f"调用STP: {' '.join(cmd)}")
                
                result = subprocess.check_output(cmd, timeout=3600).decode('utf-8')
                
                if "Valid." in result:
                    print(f"差分个数 {diff_count} 不满足（UNSAT）")
                    # 如果是右分支且递减到0仍不满足，或左分支递增到70仍不满足，则停止
                    if (self.branch == 'right' and diff_count == 0) or \
                       (self.branch == 'left' and diff_count == 69):
                        print("已达搜索边界，未找到解")
                        break
                    continue
                else:
                    # 找到解（Invalid表示存在反例，即满足条件的差分路径）
                    print(f"差分个数 {diff_count} 满足（SAT）！")
                    found = True
                    final_diff_count = diff_count
                    
                    # 保存结果到search_res目录
                    res_path = SAT_util.ripemd_res_path(self.branch, bounds_rounds, diff_count)
                    with open(res_path, "w", encoding="utf-8") as f:
                        f.write(f"RIPEMD-160 {self.branch}分支 {bounds_rounds}步差分路径搜索结果\n")
                        f.write(f"差分权重: {diff_count}\n")
                        f.write("="*60 + "\n")
                        f.write(result)
                    
                    print(f"结果已保存至: {res_path}")
                    
                    # 同时保存CVC文件用于调试
                    debug_cvc = SAT_util.SAT_tmp_folder + f"ripemd160_{self.branch}_solution_{diff_count}.cvc"
                    with open(debug_cvc, "w", encoding="utf-8") as f:
                        f.write(cvc_content)
                    
                    break
                    
            except subprocess.TimeoutExpired:
                print(f"差分个数 {diff_count} 求解超时（>3600秒）")
                continue
            except Exception as e:
                raise_error(f"STP求解出错: {str(e)}")
        
        # 清理临时文件（可选，保留用于调试）
        # if os.path.exists(self.temp_cvc):
        #     os.remove(self.temp_cvc)
        
        if found:
            print(f"\n搜索完成！找到最优差分路径（权重: {final_diff_count}）")
        else:
            print(f"\n搜索完成！未找到满足条件的差分路径")
            
        return found
    
    def search_both_branches(self, left_bounds=18, right_bounds=22):
        """
        同时搜索左右分支（用于一键分析）
        """
        results = {}
        
        # 搜索左分支
        print("\n" + "="*60)
        print("开始左分支搜索")
        print("="*60)
        left_search = RIPEMD160Search('left')
        results['left'] = left_search.search(5, left_bounds)
        
        # 搜索右分支
        print("\n" + "="*60)
        print("开始右分支搜索")
        print("="*60)
        right_search = RIPEMD160Search('right')
        results['right'] = right_search.search(5, right_bounds)
        
        # 汇总结果
        print("\n" + "="*60)
        print("搜索结果汇总")
        print("="*60)
        if results['left']:
            print("左分支：找到差分路径")
        else:
            print("左分支：未找到差分路径")
            
        if results['right']:
            print("右分支：找到差分路径")
        else:
            print("右分支：未找到差分路径")
        
        return results


# 如果直接运行此文件，执行测试
if __name__ == '__main__':
    # 测试左分支
    searcher = RIPEMD160Search('left')
    searcher.search(5, 18)