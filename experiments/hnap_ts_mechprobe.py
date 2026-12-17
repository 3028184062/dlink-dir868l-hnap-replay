#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hnap_ts_mechprobe.py — E6 v2: ts 校验机制确认(E7 逆向互证)
================================================================
E7 已定性 FUN_0001a418: ts 检查 = 每会话单调高水位
  if (atoi(incoming_ts) < atoi(session.last_ts)) reject;
  else session.last_ts = incoming_ts (字符串原样存储);
无 nonce、无时钟绑定、已接受值不失效。本脚本逐条实证:

  M1  同会话等值重放 → 过(无 nonce)          [T2 已证,复确认]
  M2  水位-1 → 拒(单调性)                     [新]
  M3  拒后等值再发 → 过(无惩罚/无锁定)        [新]
  M4  ts=2^32 → 过(atoi 饱和 INT_MAX)         [T3 已证,机制解释]
  M5  2^32 后再发 1e9 → 拒(字符串存储的
      水位被 atoi 饱和成 INT_MAX,1e9 反而变小) [新,机制铁证]
  M6  1e8 在高水位会话拒,新会话过(同一 ts 值
      因会话而异 → 阈值非全局常数)             [新]
  M7  新会话首请求 ts=0 → 预期过(水位初始为 0;
      T3 的 ts=0 拒绝是先前流量残留水位)       [新]
  M8  ts=5 后 ts=1 → 拒(单调)                 [新]
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hnap_replay_test import PWD, login, send_action, show  # noqa

ACTION = "GetNetworkStats"
SLEEP = 3
rows = []


def record(name, expect, actual, ok):
    rows.append((name, expect, actual, ok))


def fresh_login():
    for pwd in (PWD, ""):
        cred = login(user="Admin", pwd=pwd)
        if cred:
            return cred
    return None


def probe(priv, uid, ts, tag):
    time.sleep(SLEEP)
    code, res, _, ts_use = send_action(ACTION, priv, uid, ts, tag)
    show(tag, ts, code, res)
    return res


def check(name, res, expect_ok):
    ok = (res.upper() == "OK") == expect_ok
    record(name, "OK" if expect_ok else "拒", res, ok)


print("=" * 72)
print("E6-v2 ts 机制确认  %s" % time.strftime("%F %T"))
print("=" * 72)

# ---- 会话 A: 高水位演示 ----
cred = fresh_login()
if cred is None:
    sys.exit("[-] 登录失败")
priv, uid = cred
print("    S_A priv=%s uid=%s" % (priv, uid))

res = probe(priv, uid, "1000000000", "m0_watermark")   # 建水位 1e9
if res.upper() != "OK":
    sys.exit("[-] 建水位失败,设备状态异常,中止")
time.sleep(SLEEP)

res = probe(priv, uid, "1000000000", "m1_equal_replay")
check("M1 等值重放(无 nonce)", res, True)
res = probe(priv, uid, "999999999", "m2_below")
check("M2 水位-1 拒(单调性)", res, False)
res = probe(priv, uid, "1000000000", "m3_recover")
check("M3 拒后等值再发(无锁定)", res, True)
res = probe(priv, uid, "4294967296", "m4_2p32")
check("M4 ts=2^32(atoi 饱和)", res, True)
res = probe(priv, uid, "2147483647", "m5_intmax")
check("M5a ts=INT_MAX(=饱和水位)", res, True)
res = probe(priv, uid, "1000000000", "m5b_golden_now_rejected")
check("M5b 1e9 反被拒(饱和水位压过)", res, False)
res = probe(priv, uid, "100000000", "m6_1e8_highwater")
check("M6a 1e8 在高水位会话拒", res, False)
res = probe(priv, uid, "-1", "m6b_negative")
check("M6b 负数 ts 拒", res, False)

# ---- 会话 B: 同一 ts 值、低水位 ----
print("[*] 新登录 S_B(全新水位)")
cred2 = fresh_login()
if cred2 is None:
    record("S_B 登录", "成功", "失败", None)
else:
    priv2, uid2 = cred2
    res = probe(priv2, uid2, "100000000", "m6c_1e8_lowwater")
    check("M6c 同一 ts=1e8 在新会话过(阈值非全局常数)", res, True)
    res = probe(priv2, uid2, "99999999", "m6d_below_1e8")
    check("M6d 水位-1 拒(单调性复证)", res, False)
    res = probe(priv2, uid2, "0", "m6e_zero_low")
    check("M6e ts=0 < 水位1e8 拒", res, False)

# ---- 会话 C: 全新会话首请求 ts=0 ----
print("[*] 新登录 S_C(水位应为 0)")
cred3 = fresh_login()
if cred3 is None:
    record("S_C 登录", "成功", "失败", None)
else:
    priv3, uid3 = cred3
    res = probe(priv3, uid3, "0", "m7_zero_fresh")
    check("M7 新会话首请求 ts=0(水位初始 0)", res, True)
    res = probe(priv3, uid3, "5", "m8a_five")
    check("M8a ts=5(>=0)", res, True)
    res = probe(priv3, uid3, "1", "m8b_one_below")
    check("M8b ts=1 < 水位5 拒", res, False)
    res = probe(priv3, uid3, "4294967296", "m8c_2p32")
    check("M8c ts=2^32 再证饱和", res, True)

print("=" * 72)
print("E6-v2 判定汇总:")
for name, expect, actual, ok in rows:
    flag = {True: "符合预期", False: "!! 偏差 !!", None: "未完成"}[ok]
    print("  %-44s 期望[%s] 实际[%s] -> %s" % (name, expect, actual, flag))
