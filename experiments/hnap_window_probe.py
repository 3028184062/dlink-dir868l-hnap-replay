#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hnap_window_probe.py — E2: 攻击窗口钉死(>70min 跨窗重放)
==========================================================
目的:排除"3600s 会话超时"备选解释(timeout=3600 定义于
etc/services/DEVICE.ACCOUNT.php:102),并测超时是否滑动刷新。

时间线(全部带时间戳落日志):
  t=0     登录 S1 -> 钉 ts=1e9 请求 OK(捕获) —— 此后 S1 完全静默
  t=1m    登录 S2 -> 新鲜 ts 基线(滑动窗口组)
  t=50m   S2 请求#2(滑动窗口:重置空闲计时)
  t=72m   [判定A] S1 同会话同 ts 逐字节重放 -> 72min 空闲后会话是否存活
          [判定B] 登录 S3 -> 新 uid/key + ts=1e9 重放 -> 跨会话 72min
  t=80m   S2 请求#3 -> [判定C] S2 墙钟 80min 仍活 -> 超时滑动刷新证据

判读:
  A 存活 -> 会话空闲 >3600s 未过期("≥70min 无过期")
  A 拒   -> 3600s 空闲窗口坐实(有界诚实表述)
  C 存活 且 A 拒 -> 空闲超时为滑动窗口(80min>60min 墙钟仍活)
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hnap_replay_test import PWD, login, send_action, show, ts_default  # noqa

PIN_TS = "1000000000"
ACTION = "GetNetworkStats"
T0 = time.time()


def log(msg):
    el = (time.time() - T0) / 60.0
    print("[%s] (+%05.1fmin) %s" % (time.strftime("%T"), el, msg), flush=True)


def fresh_login():
    for pwd in (PWD, ""):
        cred = login(user="Admin", pwd=pwd)
        if cred:
            return cred
    return None


def until(target_min):
    """睡到 t0+target_min 分钟"""
    dest = T0 + target_min * 60
    while True:
        remain = dest - time.time()
        if remain <= 0:
            return
        time.sleep(min(remain, 30))
        # 心跳每 30s 打一条,便于后台日志观察存活
        log("等待中... (下一个事件还有 %.1fmin)" % (remain / 60.0))


def probe(priv, uid, ts, tag):
    try:
        code, res, _, ts_use = send_action(ACTION, priv, uid, ts, tag)
        show(tag, ts_use if ts else "新鲜", code, res)
        return res
    except Exception as e:
        log("    探测异常: %s: %s" % (e.__class__.__name__, str(e)[:100]))
        return "EXC"


def main():
    log("E2 攻击窗口实验启动, 预计 82min")
    # t=0 S1 捕获
    cred1 = fresh_login()
    if cred1 is None:
        sys.exit("[-] S1 登录失败")
    priv1, uid1 = cred1
    log("S1 登录成功 uid=%s" % uid1)
    time.sleep(2)
    res = probe(priv1, uid1, PIN_TS, "w2_t0_s1_capture")
    log("[t0] S1 钉ts捕获: %s (此后 S1 静默至 t=72min)" % res)
    # t=1m S2 基线
    until(1)
    cred2 = fresh_login()
    if cred2 is None:
        log("[!] S2 登录失败, 滑动窗口组作废, 继续 S1 主线")
    else:
        priv2, uid2 = cred2
        log("S2 登录成功 uid=%s" % uid2)
        time.sleep(2)
        res = probe(priv2, uid2, PIN_TS, "w2_t1_s2_base")
        log("[t1] S2 基线: %s" % res)
    # t=50m S2 滑动#2
    until(50)
    if cred2:
        res = probe(priv2, uid2, PIN_TS, "w2_t50_s2_slide")
        log("[t50] S2 滑动#2(上次请求后 49min): %s" % res)
    # t=72m 判定 A/B
    until(72)
    log("[t72] 判定A: S1 同会话逐字节重放(空闲 72min, > 3600s 超时)")
    resA = probe(priv1, uid1, PIN_TS, "w2_t72_s1_replay")
    log("[t72] 判定A 结果: %s" % ("存活(≥70min 无空闲过期)" if resA.upper() == "OK"
                                  else "拒绝(3600s 空闲窗口坐实)"))
    time.sleep(5)
    log("[t72] 判定B: 新登录 S3 + ts=1e9 跨会话重放")
    cred3 = fresh_login()
    if cred3 is None:
        log("[!] S3 登录失败(可能 antihacker), 判定B 未完成")
        resB = "LOGIN_FAIL"
    else:
        priv3, uid3 = cred3
        time.sleep(2)
        resB = probe(priv3, uid3, PIN_TS, "w2_t72_s3_cross")
    log("[t72] 判定B 结果: %s" % resB)
    # t=80m 判定 C
    until(80)
    if cred2:
        resC = probe(priv2, uid2, PIN_TS, "w2_t80_s2_slide")
        log("[t80] 判定C: S2 墙钟 80min、上次请求后 30min: %s" % resC)
        if resA.upper() != "OK" and resC.upper() == "OK":
            log("[t80] 结论: 空闲超时为滑动窗口(S1 72min空闲拒, S2 滑动后活)")
    # 收尾: S1 状态复确认
    time.sleep(5)
    resF = probe(priv1, uid1, PIN_TS, "w2_end_s1_fresh")
    log("[end] S1 新鲜ts复确认: %s" % resF)
    log("=" * 60)
    log("E2 汇总: A(同会话72min)=%s  B(跨会话72min)=%s  C(滑动80min)=%s  F(S1新鲜)=%s"
        % (resA, resB,
           resC if cred2 else "N/A", resF))


if __name__ == "__main__":
    main()
