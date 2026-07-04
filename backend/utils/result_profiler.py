#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
实验结果画像模块 ResultProfiler

用于把差分路径搜索结果、碰撞路线、碰撞验证文件解析成 AI 可稳定使用的结构化事实。
"""

from __future__ import annotations

import os
import re
import fnmatch
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

ASSERT_RE = re.compile(
    r"ASSERT\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*0b([01]+)\s*\)\s*;",
    re.IGNORECASE,
)

ROUTE_ROW_RE = re.compile(
    r"\|\s*(\d+)\s*\|\s*(0x[0-9a-fA-F]+)\s*\|\s*(0x[0-9a-fA-F]+)\s*\|"
)


class ResultProfiler:
    """将结果文件解析为 AI 友好的实验数据画像。"""

    TOTAL_ROUNDS = {
        "SHA-256": 64,
        "SHA-512": 80,
        "RIPEMD-128": 64,
        "RIPEMD-160": 80,
    }

    BLOCK_SIZE = {
        "SHA-256": 256,
        "SHA-512": 512,
        "RIPEMD-128": 128,
        "RIPEMD-160": 160,
    }

    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = os.path.abspath(base_dir or os.getcwd())

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------

    def profile_file(
        self,
        raw_path: Optional[str],
        hash_name: Optional[str] = None,
        total_rounds: Optional[int] = None,
        max_excerpt_chars: int = 12000,
    ) -> Dict[str, Any]:
        resolved_path = self.resolve_result_file_path(raw_path)
        if not resolved_path:
            fallback_alg = self._canonical_hash_name(hash_name) or "UNKNOWN"
            rp = self._empty_result_profile(fallback_alg, raw_path, total_rounds)
            cp = self._empty_constraint_profile()
            route = self._empty_route_profile()
            coll = self._empty_collision_profile()
            return {
                "file_read": False,
                "raw_path": raw_path,
                "requested_path": raw_path,
                "resolved_path": None,
                "error": "结果文件不存在或未能解析路径",
                "result_profile": rp,
                "constraint_profile": cp,
                "route_profile": route,
                "collision_profile": coll,
                "analysis_hints": self._build_analysis_hints(rp, cp, route, coll),
                "result_excerpt": "",
            }

        text = self.read_text_file(resolved_path)
        profile = self.profile_text(
            text=text,
            file_path=resolved_path,
            hash_name=hash_name,
            total_rounds=total_rounds,
            max_excerpt_chars=max_excerpt_chars,
        )
        profile["file_read"] = bool(text)
        profile["raw_path"] = raw_path
        profile["requested_path"] = raw_path
        profile["resolved_path"] = resolved_path
        return profile

    def profile_text(
        self,
        text: str,
        file_path: Optional[str] = None,
        hash_name: Optional[str] = None,
        total_rounds: Optional[int] = None,
        max_excerpt_chars: int = 12000,
    ) -> Dict[str, Any]:
        text = text or ""
        rp = self._extract_result_profile(text, file_path, hash_name, total_rounds)
        cp = self._extract_constraint_profile(text)
        route = self._extract_route_profile(text)
        coll = self._extract_collision_profile(text)
        hints = self._build_analysis_hints(rp, cp, route, coll)
        return {
            "file_read": bool(text),
            "raw_path": file_path,
            "requested_path": file_path,
            "resolved_path": file_path,
            "result_profile": rp,
            "constraint_profile": cp,
            "route_profile": route,
            "collision_profile": coll,
            "analysis_hints": hints,
            "result_excerpt": self._build_excerpt(text, max_excerpt_chars),
        }

    # ------------------------------------------------------------------
    # file helpers
    # ------------------------------------------------------------------

    def read_text_file(self, path: str, max_chars: Optional[int] = None) -> str:
        if not path or not os.path.isfile(path):
            return ""
        for enc in ("utf-8", "utf-8-sig", "gb18030"):
            try:
                with open(path, "r", encoding=enc) as f:
                    return f.read(max_chars)
            except UnicodeDecodeError:
                continue
            except Exception:
                return ""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read(max_chars)
        except Exception:
            return ""

    def resolve_result_file_path(self, raw_path: Optional[str]) -> Optional[str]:
        if not raw_path:
            return None
        clean = self._normalize_path(str(raw_path))
        candidates = [clean]
        if not os.path.isabs(clean):
            candidates.append(os.path.join(self.base_dir, clean))
        stripped = clean.lstrip("." + os.sep).lstrip(os.sep)
        if stripped:
            candidates.append(os.path.join(self.base_dir, stripped))

        normalized = clean.replace("\\", "/").replace(os.sep, "/")
        lowered = normalized.lower()
        for marker in ("results/", "search_res/", "collision_pairs/", "sat_tmp/"):
            idx = lowered.find(marker)
            if idx >= 0:
                suffix = normalized[idx:].replace("/", os.sep)
                candidates.append(os.path.join(self.base_dir, suffix))
                if marker in ("search_res/", "collision_pairs/"):
                    candidates.append(os.path.join(self.base_dir, "results", suffix))

        for item in candidates:
            p = os.path.abspath(item)
            if os.path.isfile(p):
                return p

        filename = os.path.basename(clean)
        if not filename:
            return None
        patterns = self._build_filename_patterns(filename)
        matches: List[str] = []
        for directory in self._candidate_result_dirs():
            if not os.path.isdir(directory):
                continue
            for root, _, files in os.walk(directory):
                for name in files:
                    if any(fnmatch.fnmatch(name, pat) for pat in patterns):
                        matches.append(os.path.abspath(os.path.join(root, name)))
        return max(matches, key=lambda p: os.path.getmtime(p)) if matches else None

    def _candidate_result_dirs(self) -> List[str]:
        dirs = [
            self.base_dir,
            os.path.join(self.base_dir, "results"),
            os.path.join(self.base_dir, "results", "search_res"),
            os.path.join(self.base_dir, "results", "collision_pairs"),
            os.path.join(self.base_dir, "search_res"),
            os.path.join(self.base_dir, "collision_pairs"),
            os.path.join(self.base_dir, "SAT_tmp"),
        ]
        try:
            for name in os.listdir(self.base_dir):
                full = os.path.join(self.base_dir, name)
                if os.path.isdir(full) and any(k in name.lower() for k in ("result", "search", "collision")):
                    dirs.append(full)
        except Exception:
            pass
        out: List[str] = []
        for d in dirs:
            d = os.path.abspath(self._normalize_path(d))
            if d not in out:
                out.append(d)
        return out

    def _normalize_path(self, path: str) -> str:
        path = str(path or "").strip().strip('"').strip("'")
        path = path.replace("\\", os.sep).replace("/", os.sep)
        while os.sep + os.sep in path:
            path = path.replace(os.sep + os.sep, os.sep)
        return path

    def _build_filename_patterns(self, filename: str) -> List[str]:
        stem, ext = os.path.splitext(filename)
        patterns = [filename]
        if filename.endswith("_res.txt"):
            patterns.append(filename[:-len("_res.txt")] + "*_res.txt")
        if stem and ext:
            patterns.append(stem + "*" + ext)
        return list(dict.fromkeys(patterns))

    # ------------------------------------------------------------------
    # result profile
    # ------------------------------------------------------------------

    def _empty_result_profile(self, algorithm: str, file_path: Optional[str], total_rounds: Optional[int]) -> Dict[str, Any]:
        return {
            "algorithm": algorithm,
            "hash_function": algorithm,
            "result_type": "unknown",
            "branch": None,
            "steps": None,
            "total_rounds": total_rounds or self._default_total_rounds(algorithm),
            "coverage_ratio_percent": None,
            "start_step": None,
            "end_step": None,
            "message_boundary": None,
            "objective_name": None,
            "objective_value": None,
            "search_or_verify_time": None,
            "file_name": os.path.basename(str(file_path)) if file_path else None,
            "block_size": self._block_size(algorithm),
        }

    def _extract_result_profile(self, text: str, file_path: Optional[str], hash_name: Optional[str], total_rounds: Optional[int]) -> Dict[str, Any]:
        alg = self._detect_algorithm(text, file_path, hash_name)
        rounds = total_rounds or self._default_total_rounds(alg)
        steps = self._extract_steps(text, file_path)
        coverage = round(steps / rounds * 100, 2) if steps is not None and rounds else None
        obj_name, obj_value = self._extract_objective(text)
        return {
            "algorithm": alg,
            "hash_function": alg,
            "result_type": self._detect_result_type(text, file_path),
            "branch": self._detect_branch(text, file_path),
            "steps": steps,
            "total_rounds": rounds,
            "coverage_ratio_percent": coverage,
            "start_step": self._extract_int_after_labels(text, ["起始步", "start step", "start_step"]),
            "end_step": self._extract_int_after_labels(text, ["结束步", "end step", "end_step"]),
            "message_boundary": self._extract_int_after_labels(text, ["消息边界", "message boundary", "message_boundary"]),
            "objective_name": obj_name,
            "objective_value": obj_value,
            "search_or_verify_time": self._extract_line_after_label(text, ["搜索时间", "验证时间", "生成时间"]),
            "file_name": os.path.basename(file_path) if file_path else None,
            "block_size": self._block_size(alg),
        }

    def _detect_algorithm(self, text: str, file_path: Optional[str], hash_name: Optional[str]) -> str:
        # priority: text/title > filename/path > hash_name fallback > UNKNOWN
        for blob in ((text or "")[:5000], file_path or "", hash_name or ""):
            alg = self._find_algorithm(blob)
            if alg:
                return alg
        return "UNKNOWN"

    def _find_algorithm(self, blob: str) -> Optional[str]:
        low = (blob or "").lower()
        if re.search(r"ripemd[-_ ]?160|rmd[-_ ]?160", low):
            return "RIPEMD-160"
        if re.search(r"ripemd[-_ ]?128|rmd[-_ ]?128", low):
            return "RIPEMD-128"
        if re.search(r"sha[-_ ]?512", low):
            return "SHA-512"
        if re.search(r"sha[-_ ]?256", low):
            return "SHA-256"
        return self._canonical_hash_name(blob)

    def _canonical_hash_name(self, hash_name: Optional[str]) -> Optional[str]:
        if not hash_name:
            return None
        key = str(hash_name).strip().lower().replace("_", "").replace("-", "").replace(" ", "")
        return {
            "sha256": "SHA-256",
            "sha512": "SHA-512",
            "ripemd128": "RIPEMD-128",
            "rmd128": "RIPEMD-128",
            "ripemd160": "RIPEMD-160",
            "rmd160": "RIPEMD-160",
        }.get(key)

    def _default_total_rounds(self, algorithm: Optional[str]) -> Optional[int]:
        return self.TOTAL_ROUNDS.get(algorithm or "")

    def _block_size(self, algorithm: Optional[str]) -> Optional[int]:
        return self.BLOCK_SIZE.get(algorithm or "")

    def _detect_result_type(self, text: str, file_path: Optional[str]) -> str:
        text = text or ""
        low = text.lower()
        file_low = os.path.basename(file_path or "").lower()
        if (
            "碰撞验证" in text or "哈希对比结果" in text or "验证成功" in text or "验证通过" in text
            or "free-start collision" in low or "collision verification" in low or "collision_verify" in file_low
            or (file_low.endswith("_collision.txt") and "hash_r" not in file_low)
        ):
            return "collision_verification"
        if "碰撞搜索结果" in text or ("找到一条" in text and "路线" in text) or "路线每轮输入输出状态" in text or "round index" in low:
            return "collision_route"
        if "差分路径搜索结果" in text or "stp求解器输出" in low or "assert(" in low:
            return "differential_path"
        return "unknown"

    def _detect_branch(self, text: str, file_path: Optional[str]) -> Optional[str]:
        blob = f"{file_path or ''}\n{(text or '')[:1000]}".lower()
        if "right分支" in blob or re.search(r"[_\-]right[_\-.]", blob):
            return "right"
        if "left分支" in blob or re.search(r"[_\-]left[_\-.]", blob):
            return "left"
        return None

    def _extract_steps(self, text: str, file_path: Optional[str]) -> Optional[int]:
        sources = [(text or "")[:3000], os.path.basename(file_path or "")]
        patterns = [
            r"步数\s*[:：=]\s*(\d+)\s*步?",
            r"找到一条\s*(\d+)\s*轮路线",
            r"(\d+)\s*步",
            r"(\d+)\s*轮",
            r"(\d+)\s*step",
            r"(\d+)_?step",
            r"[_\-]r(\d+)[_\-.]",
            r"[_\-]s(\d+)[_\-.]",
        ]
        for source in sources:
            for pattern in patterns:
                m = re.search(pattern, source, flags=re.IGNORECASE)
                if m:
                    value = int(m.group(1))
                    if 0 < value <= 160:
                        return value
        return None

    def _extract_objective(self, text: str) -> Tuple[Optional[str], Optional[int]]:
        for pattern, name in [
            (r"差分权重\s*[:：]\s*(\d+)", "差分权重"),
            (r"最优条件数\s*[:：]\s*(\d+)", "最优条件数"),
            (r"最优汉明权重\s*[:：]\s*(\d+)", "最优汉明权重"),
            (r"汉明权重\s*[:：]\s*(\d+)", "汉明权重"),
            (r"\bHW\b\s*[:：=]\s*(\d+)", "HW"),
            (r"Hamming\s*Weight\s*[:：=]\s*(\d+)", "Hamming Weight"),
        ]:
            m = re.search(pattern, text or "", flags=re.IGNORECASE)
            if m:
                return name, int(m.group(1))
        return None, None

    def _extract_int_after_labels(self, text: str, labels: List[str]) -> Optional[int]:
        for label in labels:
            # ordinary label: value
            m = re.search(rf"{re.escape(label)}\s*[:：=]\s*(\d+)", text or "", flags=re.IGNORECASE)
            if m:
                return int(m.group(1))
        # special Chinese phrase: 差异总结: 共3个消息字不同
        if any(label == "差异总结" for label in labels):
            m = re.search(r"差异总结\s*[:：].*?共\s*(\d+)\s*个消息字不同", text or "")
            if m:
                return int(m.group(1))
        return None

    def _extract_line_after_label(self, text: str, labels: List[str]) -> Optional[str]:
        for label in labels:
            m = re.search(rf"{re.escape(label)}\s*[:：]\s*([^\n\r]+)", text or "", flags=re.IGNORECASE)
            if m:
                return m.group(1).strip()
        return None

    # ------------------------------------------------------------------
    # constraint profile
    # ------------------------------------------------------------------

    def _extract_constraint_profile(self, text: str) -> Dict[str, Any]:
        matches = list(ASSERT_RE.finditer(text or ""))
        if not matches:
            return self._empty_constraint_profile()

        values = Counter()
        prefixes = Counter()
        categories = Counter()
        steps = Counter()
        samples: List[str] = []
        max_bit = 0

        for m in matches:
            var, value = m.group(1), m.group(2)
            values[value] += 1
            prefix = self._variable_prefix(var)
            prefixes[prefix] += 1
            categories[self._categorize_prefix(prefix)] += 1
            step = self._extract_step_from_variable(var)
            if step is not None:
                steps[str(step)] += 1
            bit = self._extract_bit_index_from_variable(var)
            if bit is not None:
                max_bit = max(max_bit, bit)
            if len(samples) < 20:
                samples.append(m.group(0).strip())

        zero = values.get("0", 0)
        one = values.get("1", 0)
        fixed = zero + one
        return {
            "assert_count": len(matches),
            "value_counts": dict(values),
            "zero_count": zero,
            "one_count": one,
            "zero_ratio": round(zero / fixed, 4) if fixed else None,
            "one_ratio": round(one / fixed, 4) if fixed else None,
            "prefix_counts": dict(prefixes.most_common()),
            "category_counts": dict(categories.most_common()),
            "step_constraint_counts": dict(steps.most_common()),
            "hotspot_steps": [{"step": k, "count": v} for k, v in steps.most_common(10)],
            "dominant_prefix_steps": self._dominant_prefix_by_step(matches),
            "bit_width_hint": 64 if max_bit >= 32 else 32,
            "sample_asserts": samples,
        }

    def _empty_constraint_profile(self) -> Dict[str, Any]:
        return {
            "assert_count": 0,
            "value_counts": {},
            "zero_count": 0,
            "one_count": 0,
            "zero_ratio": None,
            "one_ratio": None,
            "prefix_counts": {},
            "category_counts": {},
            "step_constraint_counts": {},
            "hotspot_steps": [],
            "dominant_prefix_steps": {},
            "bit_width_hint": None,
            "sample_asserts": [],
        }

    def _variable_prefix(self, variable: str) -> str:
        first = (variable or "").split("_")[0]
        return re.sub(r"\d+", "", first).lower() or "unknown"

    def _categorize_prefix(self, prefix: str) -> str:
        prefix = (prefix or "").lower()
        if prefix in {"b", "bd", "bv"}:
            return "boolean_or_local_propagation"
        if prefix in {"c", "cd", "cv"}:
            return "carry_or_addition_condition"
        if prefix in {"x", "xd", "xv", "y", "yd", "yv", "q", "qd", "qv"}:
            return "state_or_state_difference"
        if prefix in {"w", "wd", "wv"}:
            return "message_schedule_or_word_expansion"
        if prefix in {"m", "md", "mv", "mbd", "mbv", "mcd", "mcv"}:
            return "message_or_message_schedule_condition"
        if prefix.startswith("temp") or prefix in {"temp", "tempd", "tempv", "ch", "chv", "nev", "ned"}:
            return "temporary_or_modeling_auxiliary"
        return "other_or_unknown"

    def _extract_step_from_variable(self, variable: str) -> Optional[int]:
        for part in (variable or "").split("_")[1:]:
            if part.isdigit():
                return int(part)
        return None

    def _extract_bit_index_from_variable(self, variable: str) -> Optional[int]:
        for part in reversed((variable or "").split("_")):
            if part.isdigit():
                return int(part)
        return None

    def _dominant_prefix_by_step(self, matches: List[re.Match]) -> Dict[str, Dict[str, Any]]:
        by_step: Dict[str, Counter] = {}
        for m in matches:
            var = m.group(1)
            step = self._extract_step_from_variable(var)
            if step is None:
                continue
            prefix = self._variable_prefix(var)
            by_step.setdefault(str(step), Counter())[prefix] += 1
        out: Dict[str, Dict[str, Any]] = {}
        for step, counter in by_step.items():
            prefix, count = counter.most_common(1)[0]
            out[step] = {"prefix": prefix, "count": count, "category": self._categorize_prefix(prefix)}
        return out

    # ------------------------------------------------------------------
    # route profile
    # ------------------------------------------------------------------

    def _extract_route_profile(self, text: str) -> Dict[str, Any]:
        """
        提取碰撞路线 / 差异传播路线画像。

        关键点：
        - 不把所有带 | Round | 的内部调试表都混在一起。
        - 优先解析“路线每轮输入输出状态”后的主路线表。
        - 对 RIPEMD-128 46步这类碰撞路线，返回 route_profile，而不是强求 ASSERT。
        """
        text = text or ""

        def parse_rows(block: str) -> List[Dict[str, Any]]:
            rows: List[Dict[str, Any]] = []
            for m in ROUTE_ROW_RE.finditer(block or ""):
                rnd = int(m.group(1))
                diff = m.group(2)
                state = m.group(3)
                try:
                    diff_int = int(diff, 16)
                    bit_weight = diff_int.bit_count()
                    is_zero = diff_int == 0
                except Exception:
                    bit_weight = None
                    is_zero = None
                rows.append({
                    "round": rnd,
                    "difference": diff,
                    "state1": state,
                    "difference_bit_weight": bit_weight,
                    "is_zero_difference": is_zero,
                })
            return rows

        source = "full_text"
        rows: List[Dict[str, Any]] = []

        # RIPEMD-128 路线文件中，开头的“路线每轮输入输出状态”才是主路线表。
        start = text.find("路线每轮输入输出状态")
        if start >= 0:
            end_candidates = []
            for marker in ("----------------------------------第0轮", "\n第0轮", "第0轮"):
                idx = text.find(marker, start)
                if idx > start:
                    end_candidates.append(idx)
            end = min(end_candidates) if end_candidates else -1
            main_block = text[start:end] if end > start else text[start:]
            rows = parse_rows(main_block)
            if rows:
                source = "summary_route_table"

        # 其他格式没有主路线表时，退回全文扫描。
        if not rows:
            rows = parse_rows(text)
            source = "full_text_route_rows" if rows else "none"

        if not rows:
            return self._empty_route_profile()

        nonzero = [r for r in rows if r.get("is_zero_difference") is False]
        zero = [r for r in rows if r.get("is_zero_difference") is True]
        weights = [r["difference_bit_weight"] for r in rows if r.get("difference_bit_weight") is not None]

        first_nonzero = nonzero[0]["round"] if nonzero else None
        last_nonzero = nonzero[-1]["round"] if nonzero else None

        zero_after_last = None
        extinguishes_after_round = None
        if last_nonzero is not None:
            tail = [r for r in rows if r["round"] > last_nonzero]
            if tail:
                zero_after_last = all(r.get("is_zero_difference") is True for r in tail)
                if zero_after_last:
                    extinguishes_after_round = last_nonzero + 1

        if first_nonzero is None:
            pattern_summary = "路线表中未观察到非零差异。"
        elif zero_after_last:
            pattern_summary = (
                f"差异在第 {first_nonzero} 轮开始出现，"
                f"最后一次非零差异在第 {last_nonzero} 轮，"
                f"之后从第 {extinguishes_after_round} 轮起保持零差异。"
            )
        else:
            pattern_summary = (
                f"差异在第 {first_nonzero} 轮开始出现，"
                f"最后一次非零差异在第 {last_nonzero} 轮。"
            )

        return {
            "route_source": source,
            "route_rows": len(rows),
            "zero_difference_rounds": len(zero),
            "nonzero_difference_rounds": len(nonzero),
            "first_nonzero_round": first_nonzero,
            "last_nonzero_round": last_nonzero,
            "active_round_span": (
                (last_nonzero - first_nonzero + 1)
                if first_nonzero is not None and last_nonzero is not None
                else None
            ),
            "difference_extinguishes_after_round": extinguishes_after_round,
            "zero_after_last_nonzero": zero_after_last,
            "max_difference_bit_weight": max(weights) if weights else None,
            "difference_pattern_summary": pattern_summary,
            "sample_rounds": rows[:8],
            "tail_rounds": rows[-8:],
        }

    def _empty_route_profile(self) -> Dict[str, Any]:
        return {
            "route_source": None,
            "route_rows": 0,
            "zero_difference_rounds": 0,
            "nonzero_difference_rounds": 0,
            "first_nonzero_round": None,
            "last_nonzero_round": None,
            "active_round_span": None,
            "difference_extinguishes_after_round": None,
            "zero_after_last_nonzero": None,
            "max_difference_bit_weight": None,
            "difference_pattern_summary": None,
            "sample_rounds": [],
            "tail_rounds": [],
        }

    def _extract_collision_profile(self, text: str) -> Dict[str, Any]:
        text = text or ""
        first, second = self._extract_hash_or_compression_outputs(text)
        hash_equal = None
        if first and second:
            hash_equal = self._normalize_digest(first) == self._normalize_digest(second)

        left_equal, right_equal = self._extract_branch_state_equalities(text)
        state_collision = None
        if left_equal is not None or right_equal is not None:
            state_collision = bool(left_equal and right_equal)

        collision_type = self._extract_line_after_label(text, ["碰撞类型", "类型"])
        low = text.lower()
        if not collision_type:
            if "自由起始" in text or re.search(r"free[- ]?start", low):
                collision_type = "自由起始碰撞"
            elif "消息碰撞对" in text:
                collision_type = "消息碰撞对"
            elif "压缩函数" in text and "验证" in text:
                collision_type = "压缩函数碰撞验证"
            elif "状态对比" in text or state_collision is True:
                collision_type = "状态碰撞验证"

        message_diff = self._extract_message_difference_profile(text)

        return {
            "collision_type": collision_type,
            "verification_success": self._detect_verification_success(text),
            "hash_equal": hash_equal,
            "first_hash": first,
            "second_hash": second,
            "is_free_start": bool(re.search(r"自由起始|free[- ]?start", text, flags=re.IGNORECASE)),
            "state_collision": state_collision,
            "left_branch_equal": left_equal,
            "right_branch_equal": right_equal,
            "message_difference_profile": message_diff,
        }

    def _empty_collision_profile(self) -> Dict[str, Any]:
        return {
            "collision_type": None,
            "verification_success": False,
            "hash_equal": None,
            "first_hash": None,
            "second_hash": None,
            "is_free_start": False,
            "state_collision": None,
            "left_branch_equal": None,
            "right_branch_equal": None,
            "message_difference_profile": {},
        }

    def _detect_verification_success(self, text: str) -> bool:
        text = text or ""
        if re.search(r"验证成功|验证通过|\[?\s*✓\s*\]?", text, flags=re.IGNORECASE):
            return True
        # 避免把 STP/SAT 输出中的 Valid/Invalid 误判成碰撞验证成功。
        if re.search(r"\bvalid\b", text, flags=re.IGNORECASE) and re.search(r"碰撞|collision|哈希对比", text, flags=re.IGNORECASE):
            return True
        return False

    def _extract_hash_or_compression_outputs(self, text: str) -> Tuple[Optional[str], Optional[str]]:
        first_patterns = [
            r"第一组消息\s*\d+\s*步压缩输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第一组消息压缩输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第一组压缩输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第一组输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第一组消息哈希\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第一组哈希\s*[:：]\s*([0-9a-fA-F\s]+)",
        ]
        second_patterns = [
            r"第二组消息\s*\d+\s*步压缩输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第二组消息压缩输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第二组压缩输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第二组输出\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第二组消息哈希\s*[:：]\s*([0-9a-fA-F\s]+)",
            r"第二组哈希\s*[:：]\s*([0-9a-fA-F\s]+)",
        ]
        return self._first_match(text, first_patterns), self._first_match(text, second_patterns)

    def _first_match(self, text: str, patterns: List[str]) -> Optional[str]:
        for pat in patterns:
            m = re.search(pat, text or "", flags=re.IGNORECASE)
            if m:
                return " ".join(m.group(1).strip().split())
        return None

    def _normalize_digest(self, value: str) -> str:
        return re.sub(r"\s+", "", value or "").lower()

    def _extract_branch_state_equalities(self, text: str) -> Tuple[Optional[bool], Optional[bool]]:
        left = self._state_value(text, r"左分支\s*X\[\d+\]\s*[:：]\s*([0-9a-fA-F]+)")
        left_p = self._state_value(text, r"左分支\s*X'\[\d+\]\s*[:：]\s*([0-9a-fA-F]+)")
        right = self._state_value(text, r"右分支\s*Y\[\d+\]\s*[:：]\s*([0-9a-fA-F]+)")
        right_p = self._state_value(text, r"右分支\s*Y'\[\d+\]\s*[:：]\s*([0-9a-fA-F]+)")
        left_equal = (left.lower() == left_p.lower()) if left and left_p else None
        right_equal = (right.lower() == right_p.lower()) if right and right_p else None
        return left_equal, right_equal

    def _state_value(self, text: str, pattern: str) -> Optional[str]:
        m = re.search(pattern, text or "", flags=re.IGNORECASE)
        return m.group(1).strip() if m else None

    def _extract_message_difference_profile(self, text: str) -> Dict[str, Any]:
        profile: Dict[str, Any] = {}
        count = self._extract_int_after_labels(text, ["差异总结"])
        if count is None:
            m = re.search(r"共\s*(\d+)\s*个消息字不同", text or "")
            if m:
                count = int(m.group(1))
        positions = self._extract_list_after_label(text, "差异位置")
        xor_positions = [int(x) for x in re.findall(r"m'\[\s*(\d+)\s*\].*?\[XOR\s*=", text or "")]
        if count is not None:
            profile["different_word_count"] = count
        if positions is not None:
            profile["difference_positions"] = positions
        if xor_positions:
            profile["xor_positions"] = xor_positions
        elif positions is not None:
            profile["xor_positions"] = positions
        return profile

    def _extract_list_after_label(self, text: str, label: str) -> Optional[List[int]]:
        m = re.search(rf"{re.escape(label)}\s*[:：]\s*\[([^\]]*)\]", text or "")
        if not m:
            return None
        return [int(x) for x in re.findall(r"\d+", m.group(1))]

    # ------------------------------------------------------------------
    # hints / excerpt
    # ------------------------------------------------------------------

    def _build_analysis_hints(self, rp: Dict[str, Any], cp: Dict[str, Any], route: Dict[str, Any], coll: Dict[str, Any]) -> Dict[str, Any]:
        if cp.get("assert_count", 0) > 0:
            richness = "rich_solver_constraints"
        elif route.get("route_rows", 0) > 0:
            richness = "collision_route_table"
        elif coll.get("verification_success"):
            richness = "collision_verification_summary"
        else:
            richness = "limited_or_unread_result"

        objective_name = rp.get("objective_name") or "HW/条件数"
        objective_value = rp.get("objective_value")
        if objective_value is not None:
            obj_interp = f"{objective_name}={objective_value} should be treated as path-condition cost / sparsity indicator, not as full attack complexity."
            proxy = f"Under a simplified independent-condition model, {objective_name}={objective_value} may be used as a rough path-level proxy, but not as a paper-level attack complexity."
        else:
            obj_interp = "No explicit HW/condition objective was parsed; complexity must not be inferred from templates."
            proxy = "No path-level HW/condition proxy should be asserted unless the result file gives it."

        can_claim = bool(coll.get("verification_success") and (coll.get("hash_equal") is True or coll.get("state_collision") is True))
        return {
            "data_richness": richness,
            "complexity_status": "proxy_only_unless_attack_framework_available",
            "can_estimate_full_attack_complexity": False,
            "can_claim_collision_verification": can_claim,
            "objective_interpretation": obj_interp,
            "allowed_proxy_statement": proxy,
            "missing_for_paper_level_complexity": [
                "differential characteristic probability",
                "uncontrolled condition probability",
                "message modification degrees of freedom",
                "starting point generation cost",
                "branch connection cost",
                "amortization strategy",
            ],
        }

    def _build_excerpt(self, text: str, max_chars: int = 12000) -> str:
        text = text or ""
        if len(text) <= max_chars:
            return text
        return text[: max_chars // 2] + "\n\n... [中间内容已截断] ...\n\n" + text[-max_chars // 2 :]


def profile_result_file(
    raw_path: Optional[str],
    hash_name: Optional[str] = None,
    total_rounds: Optional[int] = None,
    base_dir: Optional[str] = None,
    max_excerpt_chars: int = 12000,
) -> Dict[str, Any]:
    return ResultProfiler(base_dir=base_dir).profile_file(
        raw_path=raw_path,
        hash_name=hash_name,
        total_rounds=total_rounds,
        max_excerpt_chars=max_excerpt_chars,
    )


def profile_result_text(
    text: str,
    file_path: Optional[str] = None,
    hash_name: Optional[str] = None,
    total_rounds: Optional[int] = None,
    base_dir: Optional[str] = None,
    max_excerpt_chars: int = 12000,
) -> Dict[str, Any]:
    return ResultProfiler(base_dir=base_dir).profile_text(
        text=text,
        file_path=file_path,
        hash_name=hash_name,
        total_rounds=total_rounds,
        max_excerpt_chars=max_excerpt_chars,
    )
