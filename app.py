import hashlib
import hmac
import html
import json
import secrets
from datetime import date, datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components


APP_TITLE = "项目管理工作台"
DATA_DIR = Path(__file__).parent / "data"
USERS_FILE = DATA_DIR / "users.json"
TASKS_FILE = DATA_DIR / "tasks.json"
AUTH_SECRET_FILE = DATA_DIR / "auth_secret.txt"
AUTH_COOKIE_NAME = "pmw_auth"
AUTH_COOKIE_MAX_AGE_SECONDS = 30 * 24 * 60 * 60

TASK_FIELDS = [
    "优先级",
    "角色/部门",
    "任务",
    "任务描述",
    "负责人",
    "开始日期",
    "截止日期",
    "完成情况",
    "完成状态",
    "风险点",
    "卡点",
    "备注",
]

GROUPS = ["策划组", "设计组", "编辑组"]
ROLES = ["策划", "设计", "编辑"]
STATUS_OPTIONS = ["进行中", "已完成"]
PRIORITY_OPTIONS = ["高", "中", "低"]
ROLE_TO_GROUP = {"策划": "策划组", "设计": "设计组", "编辑": "编辑组"}
GROUP_TO_ROLE = {value: key for key, value in ROLE_TO_GROUP.items()}
DESIRED_USERS = {
    "liumanyi": "管理",
    "wujianhui": "策划",
    "wangpingping": "管理",
    "shengkaidi": "编辑",
    "houxinyu": "设计",
    "zhenglinxia": "设计",
    "suxue": "设计",
    "sunhuiying": "管理",
    "oupeiying": "策划",
    "dengxingbiao": "设计",
    "lishuai": "管理",
}
ADMIN_USERS = {"部门领导账号"} | {
    username for username, role in DESIRED_USERS.items() if role == "管理"
}


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, digest = stored_hash.split("$", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt).split("$", 1)[1]
    return secrets.compare_digest(candidate, digest)


def role_to_user_group(role: str) -> str:
    return "部门" if role == "管理" else ROLE_TO_GROUP[role]


def desired_user_payload(username: str, role: str, existing: dict | None = None) -> dict:
    return {
        "name": username,
        "role": role,
        "group": role_to_user_group(role),
        "is_admin": role == "管理",
        "password_hash": (existing or {}).get("password_hash") or hash_password("123"),
    }


def sync_desired_users() -> None:
    users = load_json(USERS_FILE) if USERS_FILE.exists() else {}
    changed = False
    for username, role in DESIRED_USERS.items():
        payload = desired_user_payload(username, role, users.get(username))
        if users.get(username) != payload:
            users[username] = payload
            changed = True
    if changed:
        save_json(USERS_FILE, users)


def ensure_data_files() -> None:
    DATA_DIR.mkdir(exist_ok=True)

    if not USERS_FILE.exists():
        users = {
            "sunhuiying": {
                "name": "sunhuiying",
                "role": "管理",
                "group": "部门",
                "is_admin": True,
                "password_hash": hash_password("123"),
            },
        }
        save_json(USERS_FILE, users)

    sync_desired_users()

    if not TASKS_FILE.exists():
        today = date.today()
        tasks = [
            {
                "id": "T-0001",
                "优先级": "高",
                "角色/部门": "策划组",
                "任务": "季度专题选题规划",
                "任务描述": "完成季度重点专题方向、排期和资源需求梳理。",
                "负责人": "策划组账号",
                "开始日期": today.isoformat(),
                "截止日期": today.replace(day=min(today.day, 28)).isoformat(),
                "完成情况": "40%",
                "完成状态": "进行中",
                "风险点": "跨组素材确认周期较长",
                "卡点": "部分业务输入未齐",
                "备注": "每周五同步一次进度",
                "附件/相关链接": "无",
            },
            {
                "id": "T-0002",
                "优先级": "中",
                "角色/部门": "设计组",
                "任务": "活动主视觉设计",
                "任务描述": "输出活动 KV、海报和页面视觉规范。",
                "负责人": "设计组账号",
                "开始日期": today.isoformat(),
                "截止日期": today.replace(day=min(today.day, 28)).isoformat(),
                "完成情况": "100%",
                "完成状态": "已完成",
                "风险点": "无",
                "卡点": "无",
                "备注": "已归档设计源文件",
                "附件/相关链接": "无",
            },
            {
                "id": "T-0003",
                "优先级": "中",
                "角色/部门": "编辑组",
                "任务": "推文内容编辑",
                "任务描述": "完成推文初稿、二审修改和发布前校对。",
                "负责人": "编辑组账号",
                "开始日期": today.isoformat(),
                "截止日期": today.replace(day=min(today.day, 28)).isoformat(),
                "完成情况": "65%",
                "完成状态": "进行中",
                "风险点": "采访反馈时间不确定",
                "卡点": "待补充两段业务案例",
                "备注": "优先保障本周发布",
                "附件/相关链接": "无",
            },
        ]
        save_json(TASKS_FILE, tasks)


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_json(path: Path, payload) -> None:
    with path.open("w", encoding="utf-8") as file:
        json.dump(payload, file, ensure_ascii=False, indent=2)


def load_users() -> dict:
    ensure_data_files()
    return load_json(USERS_FILE)


def load_tasks() -> list[dict]:
    ensure_data_files()
    return load_json(TASKS_FILE)


def save_tasks(tasks: list[dict]) -> None:
    save_json(TASKS_FILE, tasks)


def can_edit_task(user: dict, task: dict | None = None, group: str | None = None) -> bool:
    if user.get("is_admin") or user["name"] in ADMIN_USERS:
        return True
    task_group = group or (task or {}).get("角色/部门")
    return task_group == user.get("group")


def next_task_id(tasks: list[dict]) -> str:
    max_id = 0
    for task in tasks:
        raw_id = str(task.get("id", "")).replace("T-", "")
        if raw_id.isdigit():
            max_id = max(max_id, int(raw_id))
    return f"T-{max_id + 1:04d}"


def get_auth_secret() -> str:
    DATA_DIR.mkdir(exist_ok=True)
    if AUTH_SECRET_FILE.exists():
        return AUTH_SECRET_FILE.read_text(encoding="utf-8").strip()
    secret = secrets.token_hex(32)
    AUTH_SECRET_FILE.write_text(secret, encoding="utf-8")
    return secret


def sign_auth_payload(username: str, expires_at: int) -> str:
    message = f"{username}|{expires_at}"
    return hmac.new(
        get_auth_secret().encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def build_auth_token(username: str) -> str:
    expires_at = int((datetime.now(timezone.utc) + timedelta(days=30)).timestamp())
    signature = sign_auth_payload(username, expires_at)
    return f"{username}|{expires_at}|{signature}"


def validate_auth_token(token: str | None, users: dict) -> dict | None:
    if not token:
        return None
    try:
        username, expires_raw, signature = token.split("|", 2)
        expires_at = int(expires_raw)
    except ValueError:
        return None
    if expires_at < int(datetime.now(timezone.utc).timestamp()):
        return None
    expected = sign_auth_payload(username, expires_at)
    if not secrets.compare_digest(signature, expected):
        return None
    return users.get(username)


def set_auth_cookie(username: str) -> None:
    token = build_auth_token(username)
    components.html(
        f"""
        <script>
        document.cookie = "{AUTH_COOKIE_NAME}={token}; max-age={AUTH_COOKIE_MAX_AGE_SECONDS}; path=/; SameSite=Lax";
        </script>
        """,
        height=0,
    )


def clear_auth_cookie() -> None:
    components.html(
        f"""
        <script>
        document.cookie = "{AUTH_COOKIE_NAME}=; max-age=0; path=/; SameSite=Lax";
        setTimeout(() => window.parent.location.reload(), 100);
        </script>
        """,
        height=0,
    )


def reload_page() -> None:
    components.html(
        """
        <script>
        setTimeout(() => window.parent.location.reload(), 100);
        </script>
        """,
        height=0,
    )


def restore_user_from_cookie() -> bool:
    users = load_users()
    user = validate_auth_token(st.context.cookies.get(AUTH_COOKIE_NAME), users)
    if not user:
        return False
    st.session_state["user"] = user
    return True


def apply_styles() -> None:
    st.set_page_config(page_title=APP_TITLE, page_icon="📊", layout="wide")
    st.markdown(
        """
        <style>
        :root {
            --soft-bg: #f3f6fb;
            --panel: #ffffff;
            --line: #d8dee9;
            --line-strong: #b8c2d2;
            --nav: #152238;
            --primary: #1f5eff;
            --primary-soft: #e8efff;
            --success: #16803c;
            --warning: #b96a00;
            --danger: #c13535;
            --text-main: #182230;
            --text-muted: #667085;
            --text-light: #f8fbff;
        }
        .stApp {
            background: var(--soft-bg);
            color: var(--text-main);
        }
        [data-testid="stHeader"] {
            background: rgba(243, 246, 251, 0.94);
            border-bottom: 1px solid var(--line);
        }
        .block-container {
            padding-top: 1rem;
            padding-bottom: 2rem;
            max-width: 1500px;
        }
        [data-testid="stSidebar"] {
            background: var(--nav);
        }
        [data-testid="stSidebar"] * {
            color: var(--text-light) !important;
        }
        [data-testid="stSidebar"] .stRadio label,
        [data-testid="stSidebar"] .stRadio p {
            color: var(--text-light) !important;
            font-weight: 600;
        }
        h1, h2, h3, h4, h5, h6, p, label, span {
            color: var(--text-main);
        }
        h1 {
            font-size: 1.65rem !important;
            letter-spacing: 0;
        }
        h2, h3 {
            letter-spacing: 0;
        }
        .topbar {
            display: flex;
            align-items: center;
            gap: 12px;
            background: var(--panel);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 14px 18px;
            margin-top: 28px;
            margin-bottom: 16px;
        }
        .topbar-title {
            font-size: 1.45rem;
            font-weight: 750;
            color: var(--text-main);
        }
        .topbar-user {
            color: var(--text-muted);
            font-size: 0.92rem;
            margin-top: 3px;
        }
        .section-card {
            background: var(--panel);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 18px;
            margin-bottom: 16px;
        }
        .section-title {
            color: var(--text-main);
            font-size: 1.05rem;
            font-weight: 750;
            margin-bottom: 12px;
        }
        .metric-card {
            background: var(--panel);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 16px;
            min-height: 112px;
        }
        .metric-label {
            color: var(--text-muted);
            font-size: 0.86rem;
            margin-bottom: 8px;
        }
        .metric-value {
            color: var(--text-main);
            font-size: 1.75rem;
            font-weight: 800;
            line-height: 1.1;
        }
        .metric-sub {
            color: var(--text-muted);
            font-size: 0.86rem;
            margin-top: 8px;
        }
        .module-card {
            background: #ffffff;
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 16px;
            min-height: 196px;
        }
        .module-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        .module-name {
            font-weight: 750;
            color: var(--text-main);
        }
        .status-pill {
            display: inline-flex;
            align-items: center;
            border-radius: 999px;
            padding: 3px 9px;
            font-size: 0.78rem;
            font-weight: 700;
            background: var(--primary-soft);
            color: var(--primary);
            white-space: nowrap;
        }
        .status-done { background: #e8f7ee; color: var(--success); }
        .status-risk { background: #fff3e0; color: var(--warning); }
        .status-blocked { background: #ffecec; color: var(--danger); }
        .module-stat {
            color: var(--text-muted);
            font-size: 0.9rem;
            line-height: 1.8;
        }
        .progress-track {
            width: 100%;
            height: 9px;
            border-radius: 999px;
            background: #edf1f7;
            overflow: hidden;
            margin: 12px 0 4px;
        }
        .progress-bar {
            height: 100%;
            border-radius: 999px;
            background: var(--primary);
        }
        .attention-list {
            background: #ffffff;
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 14px;
            min-height: 156px;
        }
        .attention-title {
            font-weight: 750;
            margin-bottom: 10px;
        }
        .attention-item {
            padding: 8px 0;
            border-top: 1px solid #eef1f6;
            color: var(--text-main);
            font-size: 0.9rem;
        }
        .attention-item:first-of-type {
            border-top: 0;
        }
        .drawer-panel {
            background: var(--panel);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 16px;
            min-height: 480px;
        }
        div[data-testid="stMetric"] {
            background: var(--panel);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 14px 16px;
        }
        div[data-testid="stMetric"] * {
            color: var(--text-main) !important;
        }
        div[data-testid="stForm"] {
            background: #ffffff;
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 16px;
        }
        [data-testid="stForm"] label,
        [data-testid="stForm"] p,
        [data-testid="stForm"] span {
            color: var(--text-main);
        }
        .task-detail {
            background: var(--panel);
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 18px;
            margin-top: 8px;
        }
        .detail-row {
            display: grid;
            grid-template-columns: 150px 1fr;
            gap: 14px;
            padding: 10px 0;
            border-bottom: 1px solid #d8ebfa;
        }
        .detail-label {
            color: var(--text-main);
            font-weight: 600;
        }
        .detail-value {
            color: var(--text-main);
            word-break: break-word;
        }
        .permission-note {
            color: var(--text-muted);
            font-size: 0.92rem;
        }
        div[role="radiogroup"] label,
        div[role="radiogroup"] p,
        div[role="radiogroup"] span {
            color: #111827 !important;
        }
        div[role="radiogroup"] label:has(input:checked) {
            background: var(--primary-soft);
            border-radius: 6px;
        }
        [data-testid="stSidebar"] div[role="radiogroup"] label,
        [data-testid="stSidebar"] div[role="radiogroup"] p,
        [data-testid="stSidebar"] div[role="radiogroup"] span {
            color: var(--text-light) !important;
        }
        [data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {
            background: rgba(255, 255, 255, 0.14);
            border-radius: 6px;
        }
        .stButton > button,
        .stDownloadButton > button,
        [data-testid="stFormSubmitButton"] button,
        [data-testid="stDownloadButton"] button {
            border-radius: 6px;
            border: 1px solid var(--primary);
            background: var(--primary);
            color: var(--text-light) !important;
            min-height: 2.5rem;
        }
        .stButton > button:hover,
        .stDownloadButton > button:hover,
        [data-testid="stFormSubmitButton"] button:hover,
        [data-testid="stDownloadButton"] button:hover {
            border: 1px solid #174bd1;
            background: #174bd1;
            color: var(--text-light) !important;
        }
        .stButton > button *,
        .stDownloadButton > button *,
        [data-testid="stFormSubmitButton"] button *,
        [data-testid="stDownloadButton"] button * {
            color: var(--text-light) !important;
            font-weight: 600;
        }
        .top-logout-spacer {
            height: 28px;
        }
        .stDataFrame {
            border: 1px solid var(--line);
            border-radius: 8px;
            overflow: hidden;
            background: #ffffff;
        }
        [data-testid="stDataFrame"] {
            background: #ffffff;
        }
        [data-testid="stExpander"] details {
            border: 1px solid var(--line);
            border-radius: 8px;
            background: #ffffff;
        }
        [data-testid="stExpander"] summary {
            background: var(--primary-soft);
            border-radius: 8px 8px 0 0;
        }
        [data-testid="stExpander"] summary *,
        [data-testid="stExpander"] summary svg {
            color: var(--primary) !important;
            fill: var(--primary) !important;
            font-weight: 700;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def login_panel() -> None:
    users = load_users()
    st.title(APP_TITLE)
    st.caption("全员可查看任务进度，编辑权限按模块分配。初始账号密码均为 123。")
    with st.form("login_form"):
        username = st.selectbox("账号", list(users.keys()))
        password = st.text_input("密码", type="password")
        submitted = st.form_submit_button("登录", use_container_width=True)
    if submitted:
        user = users.get(username)
        if user and verify_password(password, user["password_hash"]):
            st.session_state["user"] = user
            set_auth_cookie(user["name"])
            reload_page()
            st.stop()
        st.error("账号或密码不正确")


def render_top_bar(user: dict) -> None:
    col_title, col_new, col_logout = st.columns([6, 1.1, 1.1])
    role_text = "管理员" if user.get("is_admin") else user["group"]
    with col_title:
        st.markdown(
            f"""
            <div class="topbar">
                <div>
                    <div class="topbar-title">{APP_TITLE}</div>
                    <div class="topbar-user">当前用户：{html.escape(user['name'])} · {html.escape(role_text)}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_new:
        st.markdown('<div class="top-logout-spacer"></div>', unsafe_allow_html=True)
        if st.button("新建任务", use_container_width=True):
            st.session_state["show_new_task"] = not st.session_state.get("show_new_task", False)
    with col_logout:
        st.markdown('<div class="top-logout-spacer"></div>', unsafe_allow_html=True)
        if st.button("退出登录", use_container_width=True):
            clear_auth_cookie()
            st.session_state.clear()
            st.stop()


def render_sidebar_directory() -> str:
    with st.sidebar:
        st.title(APP_TITLE)
        return st.radio(
            "左侧菜单",
            ["工作台", "项目总览", "我的任务", "报表导出"],
            label_visibility="collapsed",
        )


def render_filters(tasks: list[dict], prefix: str = "global") -> tuple[list[dict], dict]:
    st.subheader("任务快捷搜索")
    col_search, col_role, col_group, col_status = st.columns([2.3, 1, 1, 1])
    with col_search:
        keyword = st.text_input("全局搜索", placeholder="搜索任务、描述、负责人、风险点等", key=f"{prefix}_keyword")
    with col_role:
        role = st.selectbox("角色", ["全部"] + ROLES, key=f"{prefix}_role")
    with col_group:
        group = st.selectbox("组别", ["全部"] + GROUPS, key=f"{prefix}_group")
    with col_status:
        status = st.selectbox("状态", ["全部"] + STATUS_OPTIONS, key=f"{prefix}_status")

    filtered = tasks
    if keyword:
        lowered = keyword.strip().lower()
        filtered = [
            task
            for task in filtered
            if any(lowered in str(value).lower() for value in task.values())
        ]
    if role != "全部":
        filtered = [task for task in filtered if task.get("角色/部门") == ROLE_TO_GROUP[role]]
    if group != "全部":
        filtered = [task for task in filtered if task.get("角色/部门") == group]
    if status != "全部":
        filtered = [task for task in filtered if task.get("完成状态") == status]

    return filtered, {"keyword": keyword, "role": role, "group": group, "status": status}


def render_progress(tasks: list[dict]) -> None:
    st.subheader("模块进度")
    cols = st.columns(len(GROUPS))
    for index, group in enumerate(GROUPS):
        group_tasks = [task for task in tasks if task.get("角色/部门") == group]
        total = len(group_tasks)
        done = sum(1 for task in group_tasks if task.get("完成状态") == "已完成")
        percent = int(done / total * 100) if total else 0
        with cols[index]:
            st.metric(group, f"{done}/{total}", f"{percent}%")
            st.progress(percent / 100)


def display_task_table(tasks: list[dict], key: str) -> dict | None:
    if not tasks:
        st.info("当前筛选条件下没有任务。")
        return None

    display_df = pd.DataFrame(tasks)
    display_columns = ["id"] + TASK_FIELDS
    display_df = display_df[[column for column in display_columns if column in display_df.columns]]

    event = st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
        key=f"{key}_table",
        on_select="rerun",
        selection_mode="single-row",
        column_config={"id": st.column_config.TextColumn("任务编号")},
    )

    selected_rows = event.selection.rows if event and event.selection else []
    if selected_rows:
        selected_id = display_df.iloc[selected_rows[0]]["id"]
        return next((task for task in tasks if task.get("id") == selected_id), None)

    st.caption("点击表格中的任一行，在右侧打开任务详情。")
    return None


def render_project_overview_filters(tasks: list[dict], prefix: str) -> list[dict]:
    col_keyword, col_priority, col_group, col_role = st.columns([2.2, 1, 1, 1])
    with col_keyword:
        keyword = st.text_input("筛选", placeholder="搜索编号、任务、负责人、风险点等", key=f"{prefix}_keyword")
    with col_priority:
        priority = st.selectbox("优先级", ["全部"] + PRIORITY_OPTIONS, key=f"{prefix}_priority")
    with col_group:
        group = st.selectbox("部门", ["全部"] + GROUPS, key=f"{prefix}_group")
    with col_role:
        role = st.selectbox("角色", ["全部"] + ROLES, key=f"{prefix}_role")

    filtered = tasks
    if keyword:
        lowered = keyword.strip().lower()
        filtered = [
            task
            for task in filtered
            if lowered in str(task.get("id", "")).lower()
            or any(lowered in str(value).lower() for value in task.values())
        ]
    if priority != "全部":
        filtered = [task for task in filtered if task.get("优先级") == priority]
    if group != "全部":
        filtered = [task for task in filtered if task.get("角色/部门") == group]
    if role != "全部":
        filtered = [task for task in filtered if task.get("角色/部门") == ROLE_TO_GROUP[role]]
    return filtered


def build_project_overview_df(tasks: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "编号": task.get("id", ""),
                "优先级": task.get("优先级", ""),
                "部门": task.get("角色/部门", ""),
                "角色": GROUP_TO_ROLE.get(task.get("角色/部门", ""), ""),
                "任务": task.get("任务", ""),
            }
            for task in tasks
        ]
    )


def display_project_overview_table(tasks: list[dict], key: str) -> dict | None:
    if not tasks:
        st.info("当前筛选条件下没有任务。")
        return None

    display_df = build_project_overview_df(tasks)
    event = st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
        key=f"{key}_table",
        on_select="rerun",
        selection_mode="single-row",
        row_height=44,
    )

    selected_rows = event.selection.rows if event and event.selection else []
    if selected_rows:
        selected_id = display_df.iloc[selected_rows[0]]["编号"]
        return next((task for task in tasks if task.get("id") == selected_id), None)
    return None


def is_blank_marker(value: str | None) -> bool:
    cleaned = str(value or "").strip()
    return cleaned in {"", "无", "暂无", "-", "否"}


def is_done(task: dict) -> bool:
    return task.get("完成状态") == "已完成"


def has_risk(task: dict) -> bool:
    return not is_done(task) and not is_blank_marker(task.get("风险点"))


def has_blocker(task: dict) -> bool:
    return not is_done(task) and not is_blank_marker(task.get("卡点"))


def parse_completion_percent(task: dict) -> int:
    value = str(task.get("完成情况", "0")).strip().replace("%", "")
    try:
        return max(0, min(100, int(float(value))))
    except ValueError:
        return 100 if is_done(task) else 0


def percent_text(count: int, total: int) -> str:
    return f"{count / total:.0%}" if total else "0%"


def module_status(group_tasks: list[dict]) -> tuple[str, str]:
    if group_tasks and all(is_done(task) for task in group_tasks):
        return "已完成", "status-done"
    if any(has_blocker(task) for task in group_tasks):
        return "有卡点", "status-blocked"
    if any(has_risk(task) for task in group_tasks):
        return "有风险", "status-risk"
    return "进行中", ""


def render_metric_cards(tasks: list[dict], mine: bool = False, report: bool = False) -> None:
    total = len(tasks)
    done = sum(1 for task in tasks if is_done(task))
    in_progress = total - done
    risk_count = sum(1 for task in tasks if has_risk(task))
    today_due = sum(
        1
        for task in tasks
        if not is_done(task) and parse_task_date(task, "截止日期") == date.today()
    )

    if mine:
        cards = [
            ("我的任务", str(total), "总数"),
            ("今日到期", str(today_due), "需要今天处理"),
            ("进行中", str(in_progress), percent_text(in_progress, total)),
            ("有风险", str(risk_count), percent_text(risk_count, total)),
        ]
    elif report:
        cards = [
            ("总任务数", str(total), "全部任务"),
            ("已完成", str(done), percent_text(done, total)),
            ("进行中", str(in_progress), percent_text(in_progress, total)),
            ("风险任务", str(risk_count), percent_text(risk_count, total)),
        ]
    else:
        cards = [
            ("总任务数", str(total), "全部任务"),
            ("已完成", str(done), f"完成率 {percent_text(done, total)}"),
            ("进行中", str(in_progress), f"占比 {percent_text(in_progress, total)}"),
            ("风险提醒", str(risk_count), f"占比 {percent_text(risk_count, total)}"),
        ]

    cols = st.columns(4)
    for col, (label, value, sub) in zip(cols, cards):
        with col:
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">{html.escape(label)}</div>
                    <div class="metric-value">{html.escape(value)}</div>
                    <div class="metric-sub">{html.escape(sub)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_module_progress_cards(tasks: list[dict]) -> None:
    st.markdown('<div class="section-title">模块进度</div>', unsafe_allow_html=True)
    cols = st.columns(len(GROUPS))
    for col, group in zip(cols, GROUPS):
        group_tasks = [task for task in tasks if task.get("角色/部门") == group]
        total = len(group_tasks)
        done = sum(1 for task in group_tasks if is_done(task))
        percent = int(done / total * 100) if total else 0
        status, status_class = module_status(group_tasks)
        with col:
            st.markdown(
                f"""
                <div class="module-card">
                    <div class="module-head">
                        <div class="module-name">{html.escape(group)}</div>
                        <span class="status-pill {status_class}">{html.escape(status)}</span>
                    </div>
                    <div class="module-stat">总数量<br>{total}</div>
                    <div class="module-stat">完成量<br>{done}/{total}</div>
                    <div class="progress-track"><div class="progress-bar" style="width:{percent}%;"></div></div>
                    <div class="module-stat">进度<br>{percent}%</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_attention_column(title: str, tasks: list[dict], empty_text: str) -> None:
    items = []
    for task in tasks[:5]:
        owner = task.get("负责人", "未指定")
        due = task.get("截止日期", "无")
        items.append(
            f'<div class="attention-item">{html.escape(task.get("任务", "未命名任务"))}'
            f'<br><span style="color:#667085;">{html.escape(owner)} · 截止 {html.escape(due)}</span></div>'
        )
    if not items:
        items.append(f'<div class="attention-item" style="color:#667085;">{html.escape(empty_text)}</div>')
    st.markdown(
        f"""
        <div class="attention-list">
            <div class="attention-title">{html.escape(title)}</div>
            {''.join(items)}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_today_focus(tasks: list[dict], title: str = "今日关注") -> None:
    st.markdown(f'<div class="section-title">{html.escape(title)}</div>', unsafe_allow_html=True)
    today = date.today()
    due_limit = today + timedelta(days=2)
    due_soon = sorted(
        [
            task
            for task in tasks
            if not is_done(task) and parse_task_date(task, "截止日期") <= due_limit
        ],
        key=lambda item: parse_task_date(item, "截止日期"),
    )
    risk_tasks = [task for task in tasks if has_risk(task)]
    blocker_tasks = [task for task in tasks if has_blocker(task)]

    col_a, col_b, col_c = st.columns(3)
    with col_a:
        render_attention_column("快到期任务", due_soon, "暂无快到期任务")
    with col_b:
        render_attention_column("高风险任务", risk_tasks, "暂无高风险任务")
    with col_c:
        render_attention_column("卡点任务", blocker_tasks, "暂无卡点任务")


def render_task_split_view(
    tasks: list[dict],
    user: dict,
    all_tasks: list[dict],
    table_title: str,
    table_key: str,
) -> None:
    table_col, detail_col = st.columns([2.25, 1], gap="large")
    selected_task = None
    with table_col:
        st.markdown(f'<div class="section-title">{html.escape(table_title)}</div>', unsafe_allow_html=True)
        selected_task = display_task_table(tasks, table_key)
    with detail_col:
        st.markdown('<div class="section-title">任务详情抽屉</div>', unsafe_allow_html=True)
        if selected_task:
            render_task_detail(selected_task, user, all_tasks)
            if can_edit_task(user, selected_task) and user.get("name") != "sunhuiying":
                with st.expander("编辑当前任务", expanded=False):
                    render_task_form(user, all_tasks, "edit", selected_task)
        else:
            st.info("请选择左侧表格中的一条任务。")


def render_new_task_panel(user: dict, tasks: list[dict]) -> None:
    if not st.session_state.get("show_new_task", False):
        return
    with st.expander("新建任务", expanded=True):
        render_task_form(user, tasks, "add")


def linkify(raw_value: str) -> str:
    value = str(raw_value or "无").strip()
    if value == "无":
        return "无"
    links = []
    for item in [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]:
        parsed = urlparse(item)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            links.append(f'<a href="{item}" target="_blank">{item}</a>')
        else:
            links.append(item)
    return "<br>".join(links)


def render_task_detail(task: dict, user: dict, tasks: list[dict]) -> None:
    editable = can_edit_task(user, task)
    edit_key = f"detail_editing_{task['id']}"
    is_inline_editing = st.session_state.get(edit_key, False)

    title_col, action_col = st.columns([5, 1])
    with title_col:
        st.subheader(f"任务详情：{task.get('任务', '')}")
    with action_col:
        if user.get("name") == "sunhuiying" and not is_inline_editing:
            st.markdown('<div class="top-logout-spacer"></div>', unsafe_allow_html=True)
            if st.button("修改", key=f"detail_edit_button_{task['id']}", use_container_width=True):
                st.session_state[edit_key] = True
                st.rerun()

    if user.get("name") == "sunhuiying" and is_inline_editing:
        render_task_detail_editor(tasks, task, edit_key)
        return

    st.markdown(
        '<div class="task-detail">'
        + "".join(
            f'<div class="detail-row"><div class="detail-label">{field}</div>'
            f'<div class="detail-value">{task.get(field, "无")}</div></div>'
            for field in TASK_FIELDS
        )
        + f'<div class="detail-row"><div class="detail-label">附件/相关链接</div>'
        f'<div class="detail-value">{linkify(task.get("附件/相关链接", "无"))}</div></div>'
        + "</div>",
        unsafe_allow_html=True,
    )
    if editable:
        st.caption("你拥有该任务的编辑权限。")
    else:
        st.caption("只读权限：非相关模块用户不能修改该任务。")


def required_text_input(label: str, default: str = "", area: bool = False, key: str | None = None):
    if area:
        return st.text_area(label, value=default, key=key)
    return st.text_input(label, value=default, key=key)


def parse_task_date(task: dict, field: str) -> date:
    try:
        return date.fromisoformat(task.get(field, date.today().isoformat()))
    except ValueError:
        return date.today()


def render_task_detail_editor(tasks: list[dict], task: dict, edit_key: str) -> None:
    with st.form(f"detail_edit_{task['id']}"):
        col_a, col_b, col_c = st.columns(3)
        with col_a:
            priority = st.selectbox(
                "优先级",
                PRIORITY_OPTIONS,
                index=PRIORITY_OPTIONS.index(task.get("优先级", "中"))
                if task.get("优先级", "中") in PRIORITY_OPTIONS
                else 1,
                key=f"detail_priority_{task['id']}",
            )
            group = st.selectbox(
                "角色/部门",
                GROUPS,
                index=GROUPS.index(task.get("角色/部门", GROUPS[0]))
                if task.get("角色/部门", GROUPS[0]) in GROUPS
                else 0,
                key=f"detail_group_{task['id']}",
            )
            owner = required_text_input(
                "负责人", task.get("负责人", ""), key=f"detail_owner_{task['id']}"
            )
        with col_b:
            start_date = st.date_input(
                "开始日期",
                value=parse_task_date(task, "开始日期"),
                key=f"detail_start_{task['id']}",
            )
            due_date = st.date_input(
                "截止日期",
                value=parse_task_date(task, "截止日期"),
                key=f"detail_due_{task['id']}",
            )
            status = st.selectbox(
                "完成状态",
                STATUS_OPTIONS,
                index=STATUS_OPTIONS.index(task.get("完成状态", "进行中"))
                if task.get("完成状态", "进行中") in STATUS_OPTIONS
                else 0,
                key=f"detail_status_{task['id']}",
            )
        with col_c:
            completion = required_text_input(
                "完成情况", task.get("完成情况", ""), key=f"detail_completion_{task['id']}"
            )
            blocker = required_text_input(
                "卡点", task.get("卡点", "无"), key=f"detail_blocker_{task['id']}"
            )
            attachment = required_text_input(
                "附件/相关链接",
                task.get("附件/相关链接", "无"),
                key=f"detail_attachment_{task['id']}",
            )

        name = required_text_input("任务", task.get("任务", ""), key=f"detail_name_{task['id']}")
        description = required_text_input(
            "任务描述",
            task.get("任务描述", ""),
            area=True,
            key=f"detail_description_{task['id']}",
        )
        risk = required_text_input(
            "风险点", task.get("风险点", "无"), area=True, key=f"detail_risk_{task['id']}"
        )
        remark = required_text_input(
            "备注", task.get("备注", "无"), area=True, key=f"detail_remark_{task['id']}"
        )

        save_col, cancel_col = st.columns([1, 1])
        with save_col:
            submitted = st.form_submit_button("保存", use_container_width=True)
        with cancel_col:
            cancelled = st.form_submit_button("取消", use_container_width=True)

    if cancelled:
        st.session_state[edit_key] = False
        st.rerun()
    elif submitted:
        payload = build_task_payload(
            task["id"],
            priority,
            group,
            name,
            description,
            owner,
            start_date,
            due_date,
            completion,
            status,
            risk,
            blocker,
            remark,
            attachment,
        )
        missing = validate_task_payload(payload)
        if missing:
            st.error("以下字段为必填项，可填写“无”： " + "、".join(missing))
            return
        persist_task_payload(tasks, payload, is_edit=True)
        st.session_state[edit_key] = False
        st.success("任务详情已保存。")
        st.rerun()


def validate_task_payload(payload: dict) -> list[str]:
    missing = []
    for field in TASK_FIELDS + ["附件/相关链接"]:
        value = str(payload.get(field, "")).strip()
        if not value:
            missing.append(field)
    return missing


def persist_task_payload(tasks: list[dict], payload: dict, is_edit: bool) -> None:
    if is_edit:
        updated = [payload if item.get("id") == payload["id"] else item for item in tasks]
        save_tasks(updated)
        return
    tasks.append(payload)
    save_tasks(tasks)


def build_task_payload(
    task_id: str,
    priority: str,
    group: str,
    name: str,
    description: str,
    owner: str,
    start_date: date,
    due_date: date,
    completion: str,
    status: str,
    risk: str,
    blocker: str,
    remark: str,
    attachment: str,
) -> dict:
    return {
        "id": task_id,
        "优先级": priority,
        "角色/部门": group,
        "任务": name.strip(),
        "任务描述": description.strip(),
        "负责人": owner.strip(),
        "开始日期": start_date.isoformat(),
        "截止日期": due_date.isoformat(),
        "完成情况": completion.strip(),
        "完成状态": status,
        "风险点": risk.strip(),
        "卡点": blocker.strip(),
        "备注": remark.strip(),
        "附件/相关链接": attachment.strip(),
    }


def render_task_form(
    user: dict,
    tasks: list[dict],
    mode: str,
    task: dict | None = None,
) -> None:
    is_edit = mode == "edit"
    title = "修改任务" if is_edit else "新增任务"
    task = task or {}
    available_groups = GROUPS if user.get("is_admin") else [user["group"]]

    with st.form(f"{mode}_task_form_{task.get('id', 'new')}"):
        st.subheader(title)
        col_a, col_b, col_c = st.columns(3)
        with col_a:
            priority = st.selectbox(
                "优先级",
                PRIORITY_OPTIONS,
                index=PRIORITY_OPTIONS.index(task.get("优先级", "中"))
                if task.get("优先级", "中") in PRIORITY_OPTIONS
                else 1,
            )
            group = st.selectbox(
                "角色/部门",
                available_groups,
                index=available_groups.index(task.get("角色/部门", available_groups[0]))
                if task.get("角色/部门", available_groups[0]) in available_groups
                else 0,
            )
            owner = required_text_input("负责人", task.get("负责人", user["name"]))
        with col_b:
            start_date = st.date_input(
                "开始日期",
                value=date.fromisoformat(task.get("开始日期", date.today().isoformat())),
            )
            due_date = st.date_input(
                "截止日期",
                value=date.fromisoformat(task.get("截止日期", date.today().isoformat())),
            )
            status = st.selectbox(
                "完成状态",
                STATUS_OPTIONS,
                index=STATUS_OPTIONS.index(task.get("完成状态", "进行中"))
                if task.get("完成状态", "进行中") in STATUS_OPTIONS
                else 0,
            )
        with col_c:
            completion = required_text_input("完成情况", task.get("完成情况", "0%"))
            blocker = required_text_input("卡点", task.get("卡点", "无"))
            attachment = required_text_input("附件/相关链接", task.get("附件/相关链接", "无"))

        name = required_text_input("任务", task.get("任务", ""))
        description = required_text_input("任务描述", task.get("任务描述", ""), area=True)
        risk = required_text_input("风险点", task.get("风险点", "无"), area=True)
        remark = required_text_input("备注", task.get("备注", "无"), area=True)

        submitted = st.form_submit_button("保存任务", use_container_width=True)

    if submitted:
        if not can_edit_task(user, group=group):
            st.error("你没有该模块的编辑权限。")
            return

        payload = build_task_payload(
            task.get("id") or next_task_id(tasks),
            priority,
            group,
            name,
            description,
            owner,
            start_date,
            due_date,
            completion,
            status,
            risk,
            blocker,
            remark,
            attachment,
        )
        missing = validate_task_payload(payload)
        if missing:
            st.error("以下字段为必填项，可填写“无”： " + "、".join(missing))
            return

        persist_task_payload(tasks, payload, is_edit)
        st.success("任务已更新。" if is_edit else "任务已新增。")
        st.rerun()


def export_excel_bytes(tasks: list[dict]) -> bytes:
    task_df = pd.DataFrame(tasks)
    summary_rows = []
    for group in GROUPS:
        group_tasks = [task for task in tasks if task.get("角色/部门") == group]
        total = len(group_tasks)
        done = sum(1 for task in group_tasks if is_done(task))
        summary_rows.append(
            {
                "模块": group,
                "已完成量": done,
                "总量": total,
                "完成占比": percent_text(done, total),
            }
        )
    risk_df = pd.DataFrame(
        [
            {
                "任务": task.get("任务", ""),
                "部门": task.get("角色/部门", ""),
                "负责人": task.get("负责人", ""),
                "风险点": task.get("风险点", ""),
            }
            for task in tasks
            if has_risk(task)
        ]
    )
    detail_df = pd.DataFrame(
        [
            {
                "任务": task.get("任务", ""),
                "部门": task.get("角色/部门", ""),
                "负责人": task.get("负责人", ""),
                "状态": task.get("完成状态", ""),
                "进度": task.get("完成情况", ""),
            }
            for task in tasks
        ]
    )
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        pd.DataFrame(summary_rows).to_excel(writer, sheet_name="模块完成率", index=False)
        risk_df.to_excel(writer, sheet_name="风险任务明细", index=False)
        detail_df.to_excel(writer, sheet_name="任务明细", index=False)
        task_df.to_excel(writer, sheet_name="原始任务数据", index=False)
    return output.getvalue()


def render_reports(tasks: list[dict]) -> None:
    st.subheader("统计报表")
    total = len(tasks)
    done = sum(1 for task in tasks if is_done(task))
    risk_tasks = [task for task in tasks if has_risk(task)]

    render_metric_cards(tasks, report=True)

    st.subheader("模块完成率")
    summary = []
    for group in GROUPS:
        group_tasks = [task for task in tasks if task.get("角色/部门") == group]
        group_total = len(group_tasks)
        group_done = sum(1 for task in group_tasks if is_done(task))
        summary.append(
            {
                "模块": group,
                "已完成量": group_done,
                "总量": group_total,
                "完成占比": percent_text(group_done, group_total),
            }
        )
    st.dataframe(pd.DataFrame(summary), use_container_width=True, hide_index=True)

    st.subheader("风险任务明细")
    risk_detail = [
        {
            "任务": task.get("任务", ""),
            "部门": task.get("角色/部门", ""),
            "负责人": task.get("负责人", ""),
            "风险点": task.get("风险点", ""),
        }
        for task in risk_tasks
    ]
    if risk_detail:
        st.dataframe(pd.DataFrame(risk_detail), use_container_width=True, hide_index=True)
    else:
        st.info("暂无风险任务。")

    st.subheader("任务明细")
    task_detail = [
        {
            "任务": task.get("任务", ""),
            "部门": task.get("角色/部门", ""),
            "负责人": task.get("负责人", ""),
            "状态": task.get("完成状态", ""),
            "进度": task.get("完成情况", ""),
        }
        for task in tasks
    ]
    if task_detail:
        st.dataframe(pd.DataFrame(task_detail), use_container_width=True, hide_index=True)
    else:
        st.info("暂无任务明细。")

    st.download_button(
        "导出 Excel 报表",
        data=export_excel_bytes(tasks),
        file_name="项目管理工作台报表.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        use_container_width=True,
    )


def render_workbench_page(user: dict, all_tasks: list[dict]) -> None:
    st.subheader("工作台")
    render_metric_cards(all_tasks)
    st.divider()
    render_module_progress_cards(all_tasks)
    st.divider()
    render_today_focus(all_tasks, "今日关注")


def render_project_overview_page(user: dict, all_tasks: list[dict]) -> None:
    st.subheader("项目总览")
    list_col, detail_col = st.columns([1, 1], gap="large")
    selected_task = None

    with list_col:
        filtered_tasks = render_project_overview_filters(all_tasks, "project_overview")
        in_progress_tasks = [task for task in filtered_tasks if not is_done(task)]
        done_tasks = [task for task in filtered_tasks if is_done(task)]

        st.markdown(
            f'<div class="section-title">进行中：{len(in_progress_tasks)}</div>',
            unsafe_allow_html=True,
        )
        selected_task = display_project_overview_table(in_progress_tasks, "project_overview_progress")

        st.markdown(
            f'<div class="section-title" style="margin-top:18px;">已完成：{len(done_tasks)}</div>',
            unsafe_allow_html=True,
        )
        done_selected_task = display_project_overview_table(done_tasks, "project_overview_done")
        if done_selected_task:
            selected_task = done_selected_task

    with detail_col:
        st.markdown('<div class="section-title">任务详情</div>', unsafe_allow_html=True)
        if selected_task:
            render_task_detail(selected_task, user, all_tasks)
            if can_edit_task(user, selected_task) and user.get("name") != "sunhuiying":
                with st.expander("编辑当前任务", expanded=False):
                    render_task_form(user, all_tasks, "edit", selected_task)
        else:
            st.info("请选择左侧表格中的一条任务。")


def render_my_page(user: dict, all_tasks: list[dict]) -> None:
    my_tasks = [task for task in all_tasks if task.get("负责人") == user["name"]]
    st.subheader("我的任务")
    render_metric_cards(my_tasks, mine=True)
    st.divider()
    render_today_focus(my_tasks, "今日提醒")
    st.divider()
    render_task_split_view(my_tasks, user, all_tasks, "我负责的任务", "mine")


def main() -> None:
    apply_styles()
    ensure_data_files()
    if "user" not in st.session_state:
        if not restore_user_from_cookie():
            login_panel()
            return

    user = st.session_state["user"]
    set_auth_cookie(user["name"])
    all_tasks = load_tasks()
    render_top_bar(user)
    render_new_task_panel(user, all_tasks)
    page = render_sidebar_directory()

    if page == "工作台":
        render_workbench_page(user, all_tasks)
    elif page == "项目总览":
        render_project_overview_page(user, all_tasks)
    elif page == "我的任务":
        render_my_page(user, all_tasks)
    else:
        render_reports(all_tasks)


if __name__ == "__main__":
    main()
