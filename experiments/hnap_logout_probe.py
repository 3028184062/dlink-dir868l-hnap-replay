#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hnap_logout_probe.py — E3: Logout 撤销边界
=============================================
Logout 为 cgibin hnap_main() 原生动作(无服务端模板)。
流程:登录 S1 -> 捕获请求(钉 ts=1e9) -> HNAP Logout ->
  重放捕获请求(预期拒) -> 旧 uid + 新鲜 ts(预期拒) -> 新登录正对照。
附带记录:客户端 Logout 不清 sessionStorage(checkTimeout.js:62-73),
撤销完全依赖服务端 —— 写入报告 mitigation 节。
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hnap_replay_test import PWD, login, send_action, show  # noqa

ACTION = "GetNetworkStats"   # 与 T1-T5 相同的需认证只读载体
PIN_TS = "1000000000"
SLEEP = 2
rows = []


def record(name, expect, actual, ok):
    rows.append((name, expect, actual, ok))


def fresh_login():
    for pwd in (PWD, ""):
        cred = login(user="Admin", pwd=pwd)
        if cred:
            return cred
    return None


cred = fresh_login()
if cred is None:
    sys.exit("[-] 登录失败")
priv1, uid1 = cred
print("    S1 priv=%s uid=%s" % (priv1, uid1))
time.sleep(SLEEP)

print("[E3-1] 捕获请求(钉 ts=1e9, 登出前)")
code, res, _, _ = send_action(ACTION, priv1, uid1, PIN_TS, "e3_capture")
show("capture", PIN_TS, code, res)
record("E3 捕获请求(登出前)", "OK", res, res.upper() == "OK")
time.sleep(SLEEP)

print("[E3-2] HNAP Logout(钉 ts=1e9, 新鲜 ts 在本设备上间歇 404, 见 E1 数据)")
code, res, text, _ = send_action("Logout", priv1, uid1, PIN_TS, "e3_logout")
show("logout", PIN_TS, code, res)
print("    Logout 原始响应: %s" % text[:200].replace("\n", " "))
if res.upper() != "OK":
    print("    (Logout 未成功, 5s 后重试一次)")
    time.sleep(5)
    code, res, text, _ = send_action("Logout", priv1, uid1, PIN_TS,
                                     "e3_logout_retry")
    show("logout-retry", PIN_TS, code, res)
logout_ok = res.upper() == "OK"
time.sleep(3)

print("[E3-3] 重放捕获请求(旧 uid, 同 ts 同 HMAC)")
code, res, _, _ = send_action(ACTION, priv1, uid1, PIN_TS, "e3_replay")
show("replay-after-logout", PIN_TS, code, res)
record("E3 登出后逐字节重放", "拒绝", res or "HTTP %s" % code,
       res.upper() != "OK" if logout_ok else None)
time.sleep(SLEEP)

print("[E3-4] 旧 uid + 新鲜 ts(撤销后任何形式都应拒)")
code, res, _, _ = send_action(ACTION, priv1, uid1, None, "e3_freshts")
show("freshts-after-logout", "新鲜", code, res)
record("E3 登出后新鲜ts", "拒绝", res or "HTTP %s" % code,
       res.upper() != "OK" if logout_ok else None)
time.sleep(SLEEP)

print("[E3-5] 正对照: 新登录 + 新鲜 ts(设备功能正常)")
cred2 = fresh_login()
if cred2 is None:
    record("E3 正对照", "OK", "登录失败", None)
else:
    priv2, uid2 = cred2
    time.sleep(SLEEP)
    code, res, _, _ = send_action(ACTION, priv2, uid2, None, "e3_control")
    show("control", "新鲜", code, res)
    record("E3 正对照", "OK", res, res.upper() == "OK")

print("=" * 60)
print("E3 判定汇总:")
for name, expect, actual, ok in rows:
    flag = {True: "符合预期", False: "!! 偏差 !!", None: "未完成"}[ok]
    print("  %-28s 期望[%s] 实际[%s] -> %s" % (name, expect, actual, flag))
