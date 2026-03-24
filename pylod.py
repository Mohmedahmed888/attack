"""
تسجيل دخول تلقائي — متجر Wuilt (عملاء) أو لوحة التاجر (app.wuilt.com).

  store (افتراضي): تسجيل عميل على dialshop.wuiltstore.com ثم فتح صفحة لاحقة
    (افتراضياً: /en/account). غيّر الرابط بـ WUILT_AFTER_LOGIN_URL أو --after-login

  merchant: تسجيل صاحب المتجر على https://app.wuilt.com/account/login

أمثلة:
  set WUILT_MODE=merchant
  python pylod.py

  python pylod.py --mode merchant --headed
  python pylod.py --after-login https://dialshop.wuiltstore.com/en/account

ملاحظة: لوحة التاجر قد تعرض كود بريد بدلاً من كلمة المرور؛ أكمل يدوياً مع --headed.
"""

from __future__ import annotations

import argparse
import os
import random
import re
import sys
import time
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except OSError:
        pass

from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeout

STORE_LOGIN_URL = "https://dialshop.wuiltstore.com/en/login"
MERCHANT_LOGIN_URL = "https://app.wuilt.com/account/login"

# بعد تسجيل دخول العميل في المتجر — غيّرها لو عندك مسار مختلف
DEFAULT_AFTER_STORE_LOGIN = "https://dialshop.wuiltstore.com/en/account"

_CHROME_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_STEALTH_INIT_SCRIPT = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
window.chrome = { runtime: {} };
"""


def _load_env_file() -> None:
    env_path = Path(__file__).resolve().parent / "login.env"
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _apply_stealth_context(context, no_stealth: bool) -> None:
    if not no_stealth:
        context.add_init_script(_STEALTH_INIT_SCRIPT)


def _launch_browser(p, headed: bool, no_stealth: bool):
    launch_kwargs = {"headless": not headed}
    if not no_stealth:
        launch_kwargs["args"] = ["--disable-blink-features=AutomationControlled"]
        launch_kwargs["ignore_default_args"] = ["--enable-automation"]
    browser = p.chromium.launch(**launch_kwargs)
    context_kwargs = {
        "locale": "en-US",
        "viewport": {"width": 1280, "height": 800},
        "color_scheme": "light",
    }
    if not no_stealth:
        context_kwargs["user_agent"] = _CHROME_USER_AGENT
        context_kwargs["extra_http_headers"] = {
            "Accept-Language": "en-US,en;q=0.9,ar;q=0.8",
        }
    context = browser.new_context(**context_kwargs)
    _apply_stealth_context(context, no_stealth)
    return browser, context


def login_storefront(
    page,
    email: str,
    password: str,
    timeout: int,
) -> bool:
    page.goto(STORE_LOGIN_URL, wait_until="domcontentloaded", timeout=timeout)
    page.wait_for_selector('input[name="email"]', timeout=timeout)
    time.sleep(random.uniform(0.35, 1.1))
    page.locator('input[name="email"]').fill(email)
    page.locator('input[name="password"]').fill(password)
    time.sleep(random.uniform(0.25, 0.85))
    page.get_by_role("button", name="Login").click()
    try:
        page.wait_for_function(
            "() => !window.location.pathname.includes('/login')",
            timeout=30_000,
        )
    except PlaywrightTimeout:
        return False
    return True


def login_merchant(
    page,
    email: str,
    password: str,
    timeout: int,
) -> bool:
    page.goto(MERCHANT_LOGIN_URL, wait_until="domcontentloaded", timeout=timeout)
    page.wait_for_selector('input[name="email"]', timeout=timeout)
    time.sleep(random.uniform(0.2, 0.6))
    page.locator('input[name="email"]').fill(email)
    page.get_by_role("button", name="Next").click()

    password_box = page.locator(
        'input[name="password"], input[type="password"], input[autocomplete="current-password"]'
    )
    try:
        password_box.first.wait_for(state="visible", timeout=25_000)
    except PlaywrightTimeout:
        print(
            "لم يظهر حقل كلمة المرور. غالباً لوحة التاجر تطلب كوداً من البريد.\n"
            "شغّل: python pylod.py --mode merchant --headed\n"
            "ثم أدخل الكود يدوياً بعد خطوة البريد.",
            file=sys.stderr,
        )
        return False

    time.sleep(random.uniform(0.25, 0.7))
    password_box.first.fill(password)

    submit = page.get_by_role(
        "button", name=re.compile(r"^(Login|Sign in|Log in|Continue)$", re.I)
    )
    if submit.count() > 0:
        submit.first.click()
    else:
        page.locator('button[type="submit"]').first.click()

    try:
        page.wait_for_function(
            "() => !window.location.pathname.includes('/login')",
            timeout=35_000,
        )
    except PlaywrightTimeout:
        return False
    return True


def main() -> int:
    _load_env_file()

    parser = argparse.ArgumentParser(description="تسجيل دخول Wuilt — متجر أو تاجر")
    parser.add_argument(
        "--mode",
        choices=("store", "merchant"),
        default=os.environ.get("WUILT_MODE", "store"),
        help="store=عملاء على نطاق المتجر، merchant=لوحة التاجر app.wuilt.com",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="إظهار المتصفح",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=45_000,
        help="مهلة تحميل الصفحة (ملّي ثانية)",
    )
    parser.add_argument(
        "--no-stealth",
        action="store_true",
        help="تعطيل محاكاة المتصفح العادي",
    )
    parser.add_argument("--email", default=None, metavar="ADDR")
    parser.add_argument("--password", default=None, metavar="SECRET")
    parser.add_argument(
        "--after-login",
        default=None,
        metavar="URL",
        help="بعد نجاح الدخول (وضع store فقط): افتح هذا الرابط في نفس الجلسة",
    )
    parser.add_argument(
        "--no-after-login",
        action="store_true",
        help="بعد دخول المتجر لا تنتقل لأي صفحة (تبقى حيث انتهى تسجيل الدخول)",
    )
    args = parser.parse_args()

    email = (
        args.email.strip()
        if args.email is not None
        else os.environ.get("WUILT_EMAIL", "").strip()
    )
    password = (
        args.password
        if args.password is not None
        else os.environ.get("WUILT_PASSWORD", "")
    )

    if not email or not password:
        env_path = Path(__file__).resolve().parent / "login.env"
        print(
            "لم يُعثر على بريد أو كلمة مرور.\n\n"
            f"أنشئ {env_path} أو استخدم --email / --password\n",
            file=sys.stderr,
        )
        return 1

    after = ""
    if not args.no_after_login:
        after = (args.after_login or os.environ.get("WUILT_AFTER_LOGIN_URL", "")).strip()
        if args.mode == "store" and not after:
            after = DEFAULT_AFTER_STORE_LOGIN

    with sync_playwright() as p:
        browser, context = _launch_browser(p, args.headed, args.no_stealth)
        page = context.new_page()

        try:
            if args.mode == "store":
                ok = login_storefront(page, email, password, args.timeout)
                if not ok:
                    print(
                        "فشل تسجيل الدخول في المتجر. تحقق من البيانات أو --headed.",
                        file=sys.stderr,
                    )
                    return 2
                print("تم تسجيل الدخول في المتجر.")
                if after:
                    time.sleep(random.uniform(0.3, 0.8))
                    page.goto(after, wait_until="domcontentloaded", timeout=args.timeout)
                    print("تم فتح الصفحة:", page.url)
                else:
                    print("العنوان الحالي:", page.url)
                return 0

            ok = login_merchant(page, email, password, args.timeout)
            if not ok:
                print(
                    "لم يكتمل دخول لوحة التاجر. إن طُلب كود بريد، استخدم --headed وأكمل يدوياً.",
                    file=sys.stderr,
                )
                return 2
            print("تم تسجيل الدخول في لوحة التاجر (app.wuilt.com).")
            print("العنوان الحالي:", page.url)
            return 0

        finally:
            browser.close()


if __name__ == "__main__":
    raise SystemExit(main())
