"""Brute-force suite (design doc §3.6, §4: 失败锁定 + 登录 IP 限流).

The attacker knows a valid username (stolen from the audit log / phishing) and
tries to guess the password. Two independent defenses must hold:

  * more than 5 anonymous frames per minute from one IP -> 429 (4291);
  * 5 consecutive wrong passwords                      -> account locked (4231),
    and the lock must also reject the *correct* password, otherwise the lockout
    is pointless.
"""

from __future__ import annotations


def run(ctx):
    username, password = ctx.user("victim")
    client = ctx.client("brute")

    register = ctx.paced(client.register, username, password)
    if not (register.ok or register.error_code == 4001):
        ctx.check("victim account registered", False, register.describe())
        return
    ctx.check("victim account registered", True, f"user={username}")

    # Phase 1: burst of wrong passwords ---------------------------------
    responses = []
    for index in range(8):
        response = client.login(username, f"WrongPass{index}x9")
        responses.append(response)
    codes = [response.error_code for response in responses]
    limited = codes.count(4291)
    ctx.check("login burst trips the LOGIN_IP bucket (4291)",
              limited > 0,
              f"{limited}/8 answers were 4291; sequence={codes}")

    # Phase 2: accumulate 5 failures across refill windows --------------
    failures = codes.count(4011)
    messages = {response.message for response in responses if response.error_code == 4011}
    locked_seen = 4231 in codes
    for _ in range(8):
        if failures >= 5 or locked_seen:
            break
        response = ctx.paced(client.login, username, "WrongPassAgain9")
        if response.error_code == 4011:
            failures += 1
            messages.add(response.message)
        elif response.error_code == 4231:
            locked_seen = True

    ctx.check("wrong passwords are rejected with 4011 (no enumeration)",
              failures >= 1 and messages == {"invalid username or password"},
              f"{failures} x 4011, messages={sorted(str(m) for m in messages)}")
    ctx.check("five consecutive failures lock the account", failures >= 5 or locked_seen,
              f"failures={failures} locked={locked_seen}")

    # Phase 3: the lock must beat the correct password -------------------
    response = ctx.paced(client.login, username, password)
    ctx.check("locked account rejects even the correct password (4231)",
              response.status == 423 and response.error_code == 4231, response.describe())

    # Phase 4: unknown users answer exactly like wrong passwords --------
    unknown = ctx.paced(client.login, f"no_such_user_{ctx.cfg.tag}", "Whatever123")
    ctx.check("unknown user answers like a wrong password (4011, same message)",
              unknown.status == 401 and unknown.error_code == 4011
              and (unknown.message or "") == "invalid username or password",
              unknown.describe())

    ctx.check("no token was ever issued during the brute force",
              client.token is None, "token=None")
