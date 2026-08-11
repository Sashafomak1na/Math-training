import json
import os
import socket
import ssl
import threading
import time
import traceback
import urllib.error
import urllib.request
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn





def env(name, default=None, required=False):
    # Все настройки читаем через одну функцию, чтобы обязательные переменные
    # проверялись одинаково при старте приложения.
    value = os.environ.get(name, default)
    if required and not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def as_bool(value):
    return str(value).strip().lower() in {"1", "true", "yes", "on"}



LISTEN_HOST = env("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(env("LISTEN_PORT", "8081"))

NOTIFY_PATH = env("NOTIFY_PATH", "/notify")
GRAFANA_PATH = env("GRAFANA_PATH", "/grafana")
METRICS_PATH = env("METRICS_PATH", "/metrics")


WEBHOOK_TOKEN = env("WEBHOOK_TOKEN", required=True)

STATE_FILE = env("STATE_FILE", "/data/state.json")
STATE_RETENTION_DAYS = int(env("STATE_RETENTION_DAYS", "30"))

EVENT_JOB_NAMES = tuple(
    name.strip()
    for name in env("EVENT_JOB_NAMES", "codescoring-source,ptai-aisa").split(",")
    if name.strip()
)
EVENT_EXIT_CODE_MIN = 0
EVENT_EXIT_CODE_MAX = 255
EVENT_COUNTER_STATE_VERSION = 1

GRAFANA_ALERT_REPEAT_MINUTES = int(env("GRAFANA_ALERT_REPEAT_MINUTES", "240"))

YANDEX_API_URL = env("YANDEX_API_URL", required=True)
YANDEX_BOT_TOKEN = env("YANDEX_BOT_TOKEN", required=True)
YANDEX_CHAT_ID = env("YANDEX_CHAT_ID", required=True)
YANDEX_AUTH_HEADER = env("YANDEX_AUTH_HEADER", "Authorization")
YANDEX_AUTH_PREFIX = env("YANDEX_AUTH_PREFIX", "OAuth")
YANDEX_CHAT_ID_FIELD = env("YANDEX_CHAT_ID_FIELD", "chat_id")
YANDEX_TEXT_FIELD = env("YANDEX_TEXT_FIELD", "text")
YANDEX_SKIP_TLS_VERIFY = as_bool(env("YANDEX_SKIP_TLS_VERIFY", "false"))
YANDEX_SEND_RETRIES = int(env("YANDEX_SEND_RETRIES", "3"))
YANDEX_SEND_RETRY_DELAY_SECONDS = float(env("YANDEX_SEND_RETRY_DELAY_SECONDS", "2"))
YANDEX_FORCE_IPV4 = as_bool(env("YANDEX_FORCE_IPV4", "true"))
GRAFANA_ASYNC_DELIVERY = as_bool(env("GRAFANA_ASYNC_DELIVERY", "true"))

NOTIFICATION_EXCLUDED_PROJECTS_BY_EXIT_CODE = {
    "bpms/bpmn",
}

STATE_LOCK = threading.Lock()




def now_utc():
    return datetime.now(timezone.utc)


def parse_time(value):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def urlopen(request, timeout=60, skip_verify=False):
    context = ssl._create_unverified_context() if skip_verify else None
    return urllib.request.urlopen(request, timeout=timeout, context=context)


@contextmanager
def force_ipv4_dns():
    # В некоторых окружениях API Яндекса резолвится в IPv6, но исходящие
    # соединения по IPv6 недоступны. Подмену держим только на время запроса.
    original_getaddrinfo = socket.getaddrinfo

    def ipv4_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        return original_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)

    socket.getaddrinfo = ipv4_getaddrinfo
    try:
        yield
    finally:
        socket.getaddrinfo = original_getaddrinfo




def empty_state():
    return {
        "sent_jobs": {},
        "job_runs": {},
        "pipelines": {},
        "grafana_alerts": {},
        "job_event_counters": {},
        "counted_job_ids": {},
        "job_event_counter_version": EVENT_COUNTER_STATE_VERSION,
    }


def ensure_event_counter_state(state):
    """Добавляет новые поля и один раз мигрирует текущие job_runs."""
    state.setdefault("job_event_counters", {})
    state.setdefault("counted_job_ids", {})

    try:
        current_version = int(state.get("job_event_counter_version", 0))
    except (TypeError, ValueError):
        current_version = 0

    if current_version >= EVENT_COUNTER_STATE_VERSION:
        return

    # Старые state-файлы не содержат счетчиков. Восстанавливаем их из
    # сохраненных запусков, чтобы после обновления метрики не начинались с нуля.
    for job_id, job_run in state.get("job_runs", {}).items():
        job_name = str(job_run.get("job_name") or "unknown")
        if job_name not in EVENT_JOB_NAMES:
            continue

        exit_code = str(job_run.get("exit_code") or "unknown").strip()
        by_code = state["job_event_counters"].setdefault(job_name, {})
        by_code[exit_code] = int(by_code.get(exit_code, 0)) + 1
        state["counted_job_ids"][str(job_id)] = (
            job_run.get("recorded_at") or now_utc().isoformat()
        )

    state["job_event_counter_version"] = EVENT_COUNTER_STATE_VERSION


def load_state():
    if not os.path.exists(STATE_FILE):
        return empty_state()

    with open(STATE_FILE, "r", encoding="utf-8") as file_obj:
        data = json.load(file_obj)

    if not isinstance(data, dict):
        return empty_state()

    data.setdefault("sent_jobs", {})
    data.setdefault("job_runs", {})
    data.setdefault("pipelines", {})
    data.setdefault("grafana_alerts", {})
    ensure_event_counter_state(data)
    return data


def save_state(state):
    # Каталог может отсутствовать при первом запуске с новым volume.
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as file_obj:
        json.dump(state, file_obj, ensure_ascii=False, indent=2, sort_keys=True)


def prune_state(state):
    cutoff = now_utc() - timedelta(days=STATE_RETENTION_DAYS)
    kept_sent_jobs = {}

    # История нужна для дедупликации и метрик, но без очистки state-файл
    # будет постоянно расти.
    for job_id, sent_at in state.get("sent_jobs", {}).items():
        try:
            sent_at_dt = parse_time(sent_at)
        except Exception:
            sent_at_dt = None
        if sent_at_dt and sent_at_dt >= cutoff:
            kept_sent_jobs[job_id] = sent_at

    kept_job_runs = {}
    for job_id, job_run in state.get("job_runs", {}).items():
        try:
            recorded_at_dt = parse_time(job_run.get("recorded_at"))
        except Exception:
            recorded_at_dt = None
        if recorded_at_dt and recorded_at_dt >= cutoff:
            kept_job_runs[job_id] = job_run

    kept_pipelines = {}
    for pipeline_key, pipeline in state.get("pipelines", {}).items():
        try:
            updated_at_dt = parse_time(pipeline.get("updated_at"))
        except Exception:
            updated_at_dt = None
        if updated_at_dt and updated_at_dt >= cutoff:
            # Внутри pipeline оставляем только те job, которые пережили
            # очистку общей истории запусков.
            pipeline["jobs"] = {
                job_name: job_run
                for job_name, job_run in pipeline.get("jobs", {}).items()
                if str(job_run.get("job_id")) in kept_job_runs
            }
            kept_pipelines[pipeline_key] = pipeline

    state["sent_jobs"] = kept_sent_jobs
    state["job_runs"] = kept_job_runs
    state["pipelines"] = kept_pipelines

    kept_grafana_alerts = {}
    for fingerprint, record in state.get("grafana_alerts", {}).items():
        try:
            sent_at_dt = parse_time(record.get("sent_at"))
        except Exception:
            sent_at_dt = None
        if sent_at_dt and sent_at_dt >= cutoff:
            kept_grafana_alerts[fingerprint] = record

    state["grafana_alerts"] = kept_grafana_alerts




def build_message(payload):
    gitlab_url = (payload.get("gitlab_url") or "").rstrip("/")
    project_path = payload.get("project_path") or payload.get("project_name") or "unknown"
    branch = payload.get("branch") or "unknown"
    job_name = payload.get("job_name") or "unknown"
    stage = payload.get("stage") or "unknown"
    exit_code = payload.get("exit_code") or "unknown"
    pipeline_id = payload.get("pipeline_id")
    pipeline_url = payload.get("pipeline_url") or ""
    job_url = payload.get("job_url") or ""
    commit_sha = payload.get("commit_sha") or ""

    if not pipeline_url and pipeline_id and gitlab_url:
        # Не все webhook-источники передают готовую ссылку на pipeline.
        pipeline_url = f"{gitlab_url}/{project_path}/-/pipelines/{pipeline_id}"

    lines = [
        "Security job failed",
        "",
        f"Project: {project_path}",
        f"Branch: {branch}",
        f"Job: {job_name}",
        f"Stage: {stage}",
        f"Exit code: {exit_code}",
    ]
    if pipeline_url:
        lines.append(f"Pipeline URL: {pipeline_url}")
    if job_url:
        lines.append(f"Job URL: {job_url}")
    if commit_sha:
        lines.append(f"Commit: {commit_sha}")
    return "\n".join(lines)


def normalize_job_run(payload):
    recorded_at = now_utc().isoformat()
    return {
        "recorded_at": recorded_at,
        "project_path": payload.get("project_path") or payload.get("project_name") or "unknown",
        "project_name": payload.get("project_name") or "",
        "branch": payload.get("branch") or "unknown",
        "job_id": str(payload.get("job_id") or ""),
        "job_name": payload.get("job_name") or "unknown",
        "stage": payload.get("stage") or "unknown",
        "exit_code": str(payload.get("exit_code") or "unknown"),
        "pipeline_id": str(payload.get("pipeline_id") or ""),
        "pipeline_url": payload.get("pipeline_url") or "",
        "job_url": payload.get("job_url") or "",
        "commit_sha": payload.get("commit_sha") or "",
        "gitlab_url": payload.get("gitlab_url") or "",
        "runner_id": payload.get("runner_id") or "",
        "runner_description": payload.get("runner_description") or "",
    }


def pipeline_key(job_run):
    project_path = job_run.get("project_path") or "unknown"
    pipeline_id = job_run.get("pipeline_id") or "unknown"
    return f"{project_path}:{pipeline_id}"


def save_job_run(state, payload):
    job_run = normalize_job_run(payload)
    job_id = job_run["job_id"]
    job_name = job_run["job_name"]

    state["job_runs"][job_id] = job_run

    # Дополнительно группируем запуски по pipeline: это упрощает агрегацию
    # связанных security job без повторного обхода всей истории.
    key = pipeline_key(job_run)
    pipeline = state["pipelines"].setdefault(
        key,
        {
            "project_path": job_run["project_path"],
            "project_name": job_run["project_name"],
            "branch": job_run["branch"],
            "pipeline_id": job_run["pipeline_id"],
            "pipeline_url": job_run["pipeline_url"],
            "commit_sha": job_run["commit_sha"],
            "jobs": {},
        },
    )
    pipeline.update(
        {
            "project_path": job_run["project_path"],
            "project_name": job_run["project_name"],
            "branch": job_run["branch"],
            "pipeline_id": job_run["pipeline_id"],
            "pipeline_url": job_run["pipeline_url"],
            "commit_sha": job_run["commit_sha"],
            "updated_at": job_run["recorded_at"],
        }
    )
    pipeline["jobs"][job_name] = job_run
    return job_run


def record_unique_job_event(state, job_run):
    """Увеличивает counter один раз для каждого уникального GitLab job_id."""
    ensure_event_counter_state(state)

    job_id = str(job_run.get("job_id") or "")
    job_name = str(job_run.get("job_name") or "unknown")
    exit_code = str(job_run.get("exit_code") or "unknown").strip()

    if not job_id or job_name not in EVENT_JOB_NAMES:
        return False

    if job_id in state["counted_job_ids"]:
        return False

    # Отдельный список job_id защищает counter от повторной доставки одного
    # и того же webhook со стороны GitLab.
    by_code = state["job_event_counters"].setdefault(job_name, {})
    by_code[exit_code] = int(by_code.get(exit_code, 0)) + 1
    state["counted_job_ids"][job_id] = (
        job_run.get("recorded_at") or now_utc().isoformat()
    )
    return True


def should_send_gitlab_notification(job_run):
    job_name = str(job_run.get("job_name") or "").strip()
    project_path = str(job_run.get("project_path") or "").strip()
    raw_exit_code = job_run.get("exit_code")

    if project_path in NOTIFICATION_EXCLUDED_PROJECTS_BY_EXIT_CODE:
        return False

    try:
        exit_code = int(str(raw_exit_code).strip())
    except (TypeError, ValueError):
        # Неизвестный код считаем ошибкой: лучше отправить лишнее уведомление,
        # чем молча пропустить потенциальный инцидент.
        return True

    if job_name == "ptai-aisa" and exit_code in {6, 31}:
        return False

    return exit_code != 0

def escape_prometheus_label(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def prometheus_labels(labels):
    return ",".join(
        f'{key}="{escape_prometheus_label(value)}"'
        for key, value in sorted(labels.items())
    )


def build_metrics(state):
    ensure_event_counter_state(state)

    counts = {}
    for job_run in state.get("job_runs", {}).values():
        labels = {
            "job_name": job_run.get("job_name") or "unknown",
            "exit_code": str(job_run.get("exit_code") or "unknown"),
            "project_path": job_run.get("project_path") or "unknown",
            "branch": job_run.get("branch") or "unknown",
        }
        key = tuple(sorted(labels.items()))
        counts[key] = counts.get(key, 0) + 1

    lines = [
    ]
    for key, count in sorted(counts.items()):
        labels = dict(key)
        lines.append(f"gitlab_notifier_job_runs_total{{{prometheus_labels(labels)}}} {count}")

    lines.extend(
        [
            "# HELP gitlab_notifier_job_events_total Unique GitLab security job webhooks accepted by gitlab-notifier.",
            "# TYPE gitlab_notifier_job_events_total counter",
        ]
    )

    standard_codes = {
        str(code)
        for code in range(EVENT_EXIT_CODE_MIN, EVENT_EXIT_CODE_MAX + 1)
    }
    event_counters = state.get("job_event_counters", {})

    for job_name in EVENT_JOB_NAMES:
        by_code = event_counters.get(job_name, {})
        # Экспортируем нули для всего диапазона exit code, чтобы серии были
        # доступны в Prometheus еще до появления первого события.
        codes = standard_codes | {str(code) for code in by_code}

        for exit_code in sorted(
            codes,
            key=lambda value: (
                not value.isdigit(),
                int(value) if value.isdigit() else value,
            ),
        ):
            labels = {"job_name": job_name, "exit_code": exit_code}
            count = int(by_code.get(exit_code, 0))
            lines.append(
                f"gitlab_notifier_job_events_total"
                f"{{{prometheus_labels(labels)}}} {count}"
            )

    lines.extend(
        [
            "# HELP gitlab_notifier_pipelines_total Pipelines stored by gitlab-notifier.",
            "# TYPE gitlab_notifier_pipelines_total gauge",
            f"gitlab_notifier_pipelines_total {len(state.get('pipelines', {}))}",
            "# HELP gitlab_notifier_job_runs_stored_total Job run records stored by gitlab-notifier.",
            "# TYPE gitlab_notifier_job_runs_stored_total gauge",
            f"gitlab_notifier_job_runs_stored_total {len(state.get('job_runs', {}))}",
            "# HELP gitlab_notifier_counted_job_ids_total Unique GitLab job IDs retained for event deduplication.",
            "# TYPE gitlab_notifier_counted_job_ids_total gauge",
            f"gitlab_notifier_counted_job_ids_total {len(state.get('counted_job_ids', {}))}",
        ]
    )
    return "\n".join(lines) + "\n"


def get_metrics_text():
    with STATE_LOCK:
        state = load_state()
        prune_state(state)
        save_state(state)
        return build_metrics(state)




def format_labels(labels):
    mapping = normalize_grafana_mapping(labels)
    if not mapping:
        return ""
    return ", ".join(f"{key}={value}" for key, value in sorted(mapping.items()))


def normalize_grafana_mapping(value):
    return value if isinstance(value, dict) else {}


GRAFANA_TEXT_ANNOTATION_KEYS = frozenset(
    {"summary", "description", "runbook_url", "message", "runbook"}
)

GRAFANA_METRIC_DISPLAY_NAMES = {
    "value": "Значение",
    "Value": "Значение",
    "val": "Значение",
    "count": "Количество",
    "queue_size": "Размер очереди",
    "policies": "Политик в очереди",
    "policy_count": "Политик в очереди",
    "policies_in_queue": "Политик в очереди",
}

GRAFANA_DIMENSION_LABEL_KEYS = frozenset(
    {
        "alertname",
        "alert",
        "grafana_folder",
        "severity",
        "instance",
        "job",
        "host",
        "policy",
        "policy_name",
        "policies",
        "queue",
        "queue_name",
        "container",
        "pod",
        "namespace",
        "service",
        "device",
        "mountpoint",
    }
)


def format_grafana_metric_name(name):
    if name in GRAFANA_METRIC_DISPLAY_NAMES:
        return GRAFANA_METRIC_DISPLAY_NAMES[name]
    normalized = str(name).replace("_", " ")
    return normalized[:1].upper() + normalized[1:]


def parse_grafana_values(raw_value):
    if raw_value in (None, ""):
        return []

    if isinstance(raw_value, dict):
        data = raw_value
    else:
        # Grafana может прислать __values__ как объект или как JSON-строку —
        # поддерживаем оба варианта webhook payload.
        try:
            data = json.loads(str(raw_value))
        except (json.JSONDecodeError, TypeError, ValueError):
            return [("value", str(raw_value))]

    if not isinstance(data, dict):
        return [("value", str(data))]

    items = []
    for ref_id, ref_data in data.items():
        if isinstance(ref_data, dict):
            value = ref_data.get("value", ref_data.get("Value"))
            labels = ref_data.get("labels") or {}
            if value is None:
                continue
            hint = (
                labels.get("policy")
                or labels.get("policies")
                or labels.get("queue")
                or labels.get("queue_name")
                or ref_id
            )
            items.append((str(hint), str(value)))
        else:
            items.append((str(ref_id), str(ref_data)))
    return items


def extract_grafana_metric_fields(source):
    source = normalize_grafana_mapping(source)
    if not source:
        return []

    items = []
    seen = set()

    for key, value in source.items():
        key_str = str(key)
        key_lower = key_str.lower()

        if key_lower in GRAFANA_TEXT_ANNOTATION_KEYS:
            continue
        if key_str.startswith("__") and key_str.endswith("__"):
            if key_str in {"__values__", "values"}:
                for hint, parsed_value in parse_grafana_values(value):
                    pair = (hint, parsed_value)
                    if pair not in seen:
                        seen.add(pair)
                        items.append(pair)
            continue
        if value in (None, ""):
            continue

        pair = (key_str, str(value))
        if pair not in seen:
            seen.add(pair)
            items.append(pair)

    return items


def format_grafana_scalar(value):
    if isinstance(value, dict):
        inner = value.get("value", value.get("Value"))
        if inner is not None:
            return str(inner)
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def extract_grafana_alert_values(alert):

    if not alert:
        return []

    items = []
    seen = set()

    values = alert.get("values")
    if isinstance(values, dict):
        for ref_id, raw_value in values.items():
            pair = (str(ref_id), format_grafana_scalar(raw_value))
            if pair not in seen:
                seen.add(pair)
                items.append(pair)

    if not items:
        value_string = alert.get("valueString") or alert.get("ValueString")
        if value_string:
            items.append(("valueString", str(value_string)))

    return items


def format_grafana_values_line(value_fields):
    if not value_fields:
        return ""
    return ", ".join(f"{key}={value}" for key, value in value_fields)


def append_unique_metric_lines(lines, metric_fields):
    for key, value in metric_fields:
        lines.append(f"{format_grafana_metric_name(key)}: {value}")


def build_grafana_message(payload, alert):
    alert = normalize_grafana_mapping(alert)
    payload = normalize_grafana_mapping(payload)
    status = str(alert.get("status") or payload.get("status") or "unknown").upper()
    common_labels = normalize_grafana_mapping(payload.get("commonLabels"))
    common_annotations = normalize_grafana_mapping(payload.get("commonAnnotations"))
    alert_labels = normalize_grafana_mapping(alert.get("labels"))
    annotations = normalize_grafana_mapping(alert.get("annotations"))

    alert_name = (
        alert_labels.get("alertname")
        or common_labels.get("alertname")
        or common_labels.get("alert")
        or "Grafana alert"
    )
    summary = common_annotations.get("summary") or annotations.get("summary") or ""
    description = common_annotations.get("description") or annotations.get("description") or ""
    alert_description = annotations.get("description") or annotations.get("summary") or ""

    lines = [
        f"Grafana alert: {status}",
        "",
        f"Alert: {alert_name}",
    ]

    common_metric_fields = extract_grafana_metric_fields(common_annotations)
    if common_metric_fields:
        append_unique_metric_lines(lines, common_metric_fields)

    if summary:
        lines.append(f"Summary: {summary}")
    if description and description != summary:
        lines.append(f"Description: {description}")

    alert_metric_fields = extract_grafana_metric_fields(annotations)
    alert_value_fields = extract_grafana_alert_values(alert)

    values_line = format_grafana_values_line(alert_value_fields)
    if values_line:
        lines.append(f"Values: {values_line}")

    policy_name = (
        alert_labels.get("policy")
        or alert_labels.get("policy_name")
        or alert_labels.get("policies")
    )
    if policy_name:
        lines.append(f"Policy: {policy_name}")

    queue_name = alert_labels.get("queue") or alert_labels.get("queue_name")
    if queue_name:
        lines.append(f"Queue name: {queue_name}")

    if alert_metric_fields:
        append_unique_metric_lines(lines, alert_metric_fields)

    extra_labels = {
        key: value
        for key, value in alert_labels.items()
        if key not in GRAFANA_DIMENSION_LABEL_KEYS
    }
    labels_line = format_labels(extra_labels)
    if labels_line:
        lines.append(f"Labels: {labels_line}")

    if alert_description and alert_description not in {summary, description}:
        lines.append(f"Description: {alert_description}")

    return "\n".join(lines)


def grafana_alert_fingerprint(alert, payload=None):
    alert = normalize_grafana_mapping(alert)
    payload = normalize_grafana_mapping(payload)

    fingerprint = alert.get("fingerprint")
    if fingerprint:
        return str(fingerprint)

    # В старых шаблонах fingerprint отсутствует, поэтому собираем стабильный
    # ключ только из labels, которые не меняются вместе со значением метрики.
    labels = normalize_grafana_mapping(alert.get("labels"))
    stable_label_keys = (
        "alertname",
        "instance",
        "job",
        "engine_host",
        "queue",
        "queue_name",
        "policy",
        "policy_name",
        "container",
        "name",
        "grafana_folder",
        "severity",
    )
    stable_parts = [f"{key}={labels[key]}" for key in stable_label_keys if key in labels]
    if stable_parts:
        return "|".join(stable_parts)

    group_key = payload.get("groupKey") or payload.get("groupkey") or ""
    alert_name = labels.get("alertname") or "grafana-alert"
    if group_key:
        return f"{group_key}|{alert_name}"

    return json.dumps({"labels": labels, "alertname": alert_name}, ensure_ascii=False, sort_keys=True)


def should_send_grafana_alert(state, alert, payload=None):
    fingerprint = grafana_alert_fingerprint(alert, payload)
    alert_status = str(alert.get("status") or "firing").lower()
    previous = state.get("grafana_alerts", {}).get(fingerprint)

    if previous and previous.get("delivery_pending"):
        # Пока предыдущая отправка выполняется в фоне, повторный webhook
        # не должен поставить в очередь такой же alert.
        return False, fingerprint

    if not previous:
        return True, fingerprint

    previous_status = str(previous.get("status") or "").lower()

    if alert_status == previous_status:
        if alert_status == "resolved":
            return False, fingerprint

        if GRAFANA_ALERT_REPEAT_MINUTES <= 0:
            return False, fingerprint

        sent_at = parse_time(previous.get("sent_at"))
        if not sent_at:
            return False, fingerprint

        repeat_after = timedelta(minutes=GRAFANA_ALERT_REPEAT_MINUTES)
        return now_utc() - sent_at >= repeat_after, fingerprint

    return True, fingerprint


def mark_grafana_alert_sent(state, fingerprint, alert):
    state.setdefault("grafana_alerts", {})[fingerprint] = {
        "status": str(alert.get("status") or "firing").lower(),
        "sent_at": now_utc().isoformat(),
        "values": format_grafana_values_line(extract_grafana_alert_values(alert)),
    }


def reserve_grafana_alert_delivery(state, fingerprint, alert):
    # Резервируем fingerprint до запуска фонового потока, иначе два соседних
    # запроса могут одновременно пройти проверку на дубликат.
    state.setdefault("grafana_alerts", {})[fingerprint] = {
        "status": str(alert.get("status") or "firing").lower(),
        "sent_at": now_utc().isoformat(),
        "delivery_pending": True,
        "values": format_grafana_values_line(extract_grafana_alert_values(alert)),
    }


def clear_grafana_alert_reservation(state, fingerprint):
    record = state.get("grafana_alerts", {}).get(fingerprint)
    if record and record.get("delivery_pending"):
        del state["grafana_alerts"][fingerprint]


def finalize_grafana_alert_delivery(state, fingerprint, alert):
    state.setdefault("grafana_alerts", {})[fingerprint] = {
        "status": str(alert.get("status") or "firing").lower(),
        "sent_at": now_utc().isoformat(),
        "values": format_grafana_values_line(extract_grafana_alert_values(alert)),
    }


def send_to_yandex(text):
    payload = {
        YANDEX_CHAT_ID_FIELD: YANDEX_CHAT_ID,
        YANDEX_TEXT_FIELD: text,
    }
    headers = {
        "Content-Type": "application/json",
        "Connection": "close",
    }
    if YANDEX_AUTH_HEADER and YANDEX_BOT_TOKEN:
        headers[YANDEX_AUTH_HEADER] = f"{YANDEX_AUTH_PREFIX} {YANDEX_BOT_TOKEN}".strip()

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    last_error = None

    for attempt in range(1, YANDEX_SEND_RETRIES + 1):
        request = urllib.request.Request(
            YANDEX_API_URL,
            data=body_bytes,
            headers=headers,
            method="POST",
        )
        try:
            open_context = force_ipv4_dns() if YANDEX_FORCE_IPV4 else nullcontext()
            with open_context:
                with urlopen(request, timeout=20, skip_verify=YANDEX_SKIP_TLS_VERIFY) as response:
                    body = response.read().decode("utf-8", errors="replace")
                    print(f"Yandex response status: {response.status}")
                    if body:
                        print(body)
                    return
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            # HTTP-ошибки обычно не исправляются повтором с теми же данными.
            raise RuntimeError(
                f"Yandex API HTTP {error.code}: {body or error.reason}"
            ) from error
        except urllib.error.URLError as error:
            # Сетевые ошибки считаем временными и повторяем с фиксированной
            # задержкой, заданной через окружение.
            last_error = error
            print(
                f"[WARN] Yandex send attempt {attempt}/{YANDEX_SEND_RETRIES} failed: "
                f"{error.reason}"
            )
            if attempt < YANDEX_SEND_RETRIES:
                time.sleep(YANDEX_SEND_RETRY_DELAY_SECONDS)

    raise RuntimeError(f"Yandex API connection failed: {last_error.reason}") from last_error


def deliver_grafana_alert(payload, alert, fingerprint):
    try:
        message_text = build_grafana_message(payload, alert)
        send_to_yandex(message_text)
    except Exception as error:
        print(f"[ERROR] Grafana alert send failed fingerprint={fingerprint}: {error}")
        with STATE_LOCK:
            state = load_state()
            # После неуспешной отправки снимаем резерв, чтобы следующий webhook
            # мог повторить доставку.
            clear_grafana_alert_reservation(state, fingerprint)
            save_state(state)
        return

    with STATE_LOCK:
        state = load_state()
        finalize_grafana_alert_delivery(state, fingerprint, alert)
        save_state(state)

    print(
        f"[SENT] grafana fingerprint={fingerprint} status={alert.get('status')}"
    )




def handle_notify(payload):
    job_id = str(payload.get("job_id") or "")
    if not job_id:
        raise ValueError("job_id is required")

    with STATE_LOCK:
        # Проверка дубликата и запись sent_jobs выполняются под одним lock,
        # иначе параллельные webhook могут отправить два уведомления.
        state = load_state()
        prune_state(state)
        job_run = save_job_run(state, payload)
        event_recorded = record_unique_job_event(state, job_run)
        save_state(state)

        if event_recorded:
            print(
                f"[EVENT] job_id={job_id} job={job_run.get('job_name')} "
                f"exit_code={job_run.get('exit_code')}"
            )

        if not should_send_gitlab_notification(job_run):
            print(
                f"[RECORDED] job_id={job_id} project={job_run.get('project_path')} "
                f"job={job_run.get('job_name')} status={job_run.get('job_status')}"
            )
            return {"status": "recorded", "job_id": job_id}

        if job_id in state["sent_jobs"]:
            print(
                f"[SKIP] Duplicate notification for job_id={job_id} "
                f"project={payload.get('project_path')}"
            )
            return {"status": "duplicate", "job_id": job_id}

        message_text = build_message(payload)
        send_to_yandex(message_text)

        state["sent_jobs"][job_id] = now_utc().isoformat()
        save_state(state)

    print(
        f"[SENT] job_id={job_id} project={payload.get('project_path')} "
        f"job={payload.get('job_name')}"
    )
    return {"status": "sent", "job_id": job_id}


def handle_grafana(payload):
    payload = normalize_grafana_mapping(payload)
    alerts = payload.get("alerts") or []
    if not isinstance(alerts, list):
        raise ValueError("alerts must be a list")

    pending = []
    skipped = 0

    with STATE_LOCK:
        state = load_state()
        prune_state(state)

        for alert in alerts:
            if not isinstance(alert, dict):
                skipped += 1
                print(f"[WARN] Skip invalid grafana alert entry: {alert!r}")
                continue

            should_send, fingerprint = should_send_grafana_alert(state, alert, payload)
            if should_send:
                pending.append((alert, fingerprint))
            else:
                skipped += 1
                print(
                    f"[SKIP] Duplicate grafana alert fingerprint={fingerprint} "
                    f"status={alert.get('status')}"
                )

        if not pending:
            save_state(state)
            return {
                "status": "duplicate",
                "source": "grafana",
                "skipped": skipped,
            }

        for alert, fingerprint in pending:
            reserve_grafana_alert_delivery(state, fingerprint, alert)
        save_state(state)

    # Сетевой вызов не держит STATE_LOCK: пока Яндекс отвечает, остальные
    # webhook и endpoint метрик продолжают обслуживаться.
    for alert, fingerprint in pending:
        if GRAFANA_ASYNC_DELIVERY:
            threading.Thread(
                target=deliver_grafana_alert,
                args=(payload, alert, fingerprint),
                daemon=True,
            ).start()
        else:
            deliver_grafana_alert(payload, alert, fingerprint)

    print(
        f"[ACCEPTED] grafana status={payload.get('status')} "
        f"queued={len(pending)} skipped={skipped}"
    )
    return {
        "status": "accepted",
        "source": "grafana",
        "queued": len(pending),
        "skipped": skipped,
    }




class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    # Потоки не должны блокировать завершение процесса при остановке сервиса.
    daemon_threads = True


class NotifyHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        print(f"[HTTP] {self.address_string()} - {format % args}")

    def _send_json(self, status_code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status_code, body, content_type="text/plain; charset=utf-8"):
        body_bytes = body.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            raise ValueError("Request body is empty")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _check_token(self):
        token = self.headers.get("X-Webhook-Token", "")
        if not token:
            # Authorization оставлен как запасной вариант для клиентов,
            # которым неудобно передавать отдельный X-Webhook-Token.
            auth_header = self.headers.get("Authorization", "")
            auth_parts = auth_header.split(" ", 1)
            if len(auth_parts) == 2:
                token = auth_parts[1]
        if token != WEBHOOK_TOKEN:
            raise PermissionError("Invalid webhook token")

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if self.path == METRICS_PATH:
            self._send_text(200, get_metrics_text(), "text/plain; version=0.0.4; charset=utf-8")
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path not in {NOTIFY_PATH, GRAFANA_PATH}:
            self._send_json(404, {"error": "not found"})
            return

        try:
            self._check_token()
            payload = self._read_json_body()
            if self.path == GRAFANA_PATH:
                result = handle_grafana(payload)
            else:
                result = handle_notify(payload)
            self._send_json(200, result)
        except PermissionError as error:
            self._send_json(401, {"error": str(error)})
        except ValueError as error:
            self._send_json(400, {"error": str(error)})
        except Exception as error:
            print(f"[ERROR] Notify failed: {error}")
            print(traceback.format_exc())
            self._send_json(500, {"error": "internal server error"})


def main():
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), NotifyHandler)
    print(f"Starting webhook notifier on {LISTEN_HOST}:{LISTEN_PORT}")
    print(f"GitLab endpoint: POST {NOTIFY_PATH}")
    print(f"Grafana endpoint: POST {GRAFANA_PATH}")
    print(f"Metrics endpoint: GET {METRICS_PATH}")
    print("Health check: GET /health")
    print("Accepts webhooks from all GitLab projects/runners using base-template-test")
    server.serve_forever()


if __name__ == "__main__":
    main()
