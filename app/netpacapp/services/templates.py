"""Job templates: survey fields and building a job from a template."""

import json

from netpacapp.core.redaction import REDACTED_VALUE, SENSITIVE_VAR_RE, history_variables
from netpacapp.core.validation import forks_info, parse_extra_vars
from netpacapp.services.survey import collect_survey_values, survey_defaults_form, survey_env_value, untrusted_names


def build_template_job(cur, template_id, form=None, given=()):
    """Builds a job from a template with the given survey form (default values if None); returns (job, error).

    given: names of survey fields that get their value elsewhere (from earlier workflow steps).
    """

    cur.execute("""
        SELECT name, playbook_path, job_type, target, extra_vars, script_args, use_venv, secret_1, secret_2, secret_3, forks
        FROM playbook_templates WHERE template_id = %s
    """, (template_id,))
    row = cur.fetchone()
    if not row:
        return None, "Template not found"
    name, path, job_type, target, extra_vars_raw, script_args, use_venv, secret_1, secret_2, secret_3, forks = row
    job_type = job_type or "ansible"
    if job_type == "ansible" and not target:
        return None, f"Template '{name}' has no target"

    fields = [f for f in load_template_fields(cur, template_id) if f["var_name"] not in given]
    survey, error = collect_survey_values(fields, form if form is not None else survey_defaults_form(fields))
    if error:
        if form is not None:
            return None, error
        return None, (f"Template '{name}' can't run unattended: {error}. Schedules and workflows use the default values "
                      "of the survey fields; password fields are never stored.")
    hidden = [f["var_name"] for f in fields if f["field_type"] == "password" and f["var_name"] in survey]

    job = {"name": name, "job_type": job_type, "script_name": path, "target": target or "", "use_venv": bool(use_venv),
           "secrets_json": json.dumps({"secret_1": secret_1 or "", "secret_2": secret_2 or "", "secret_3": secret_3 or ""})}
    if job_type == "ansible":
        extra_vars = {**parse_extra_vars(extra_vars_raw), **survey}
        untrusted = untrusted_names(fields, survey)
        # also kept in the history: a re-run has to treat the values the same way
        info = {**forks_info(forks), **({"untrusted_vars": untrusted} if untrusted else {})}
        job["payload"] = {"extra_vars": json.dumps(extra_vars) if extra_vars else "", **info}
        job["variables"] = history_variables(extra_vars, hidden, template=name, **info)
    else:
        args = [line.strip() for line in (script_args or "").splitlines() if line.strip()]
        script_vars = {"varCount": len(args), **{f"variable{i}": arg for i, arg in enumerate(args, 1)}}
        env = {f"NETPAC_VAR_{key.upper()}": survey_env_value(value) for key, value in survey.items()}
        shown = {k: (REDACTED_VALUE if k in hidden or SENSITIVE_VAR_RE.search(k) else v) for k, v in survey.items()}
        job["payload"] = {"variables": json.dumps(script_vars), "use_venv": bool(use_venv), "env": env}
        job["variables"] = json.dumps({**script_vars, "template": name, **({"survey": shown} if shown else {})})
    return job, None


def load_template_fields(cur, template_id):
    """Returns the survey fields of a template in display order."""

    cur.execute("""
        SELECT var_name, label, field_type, required, default_value, options
        FROM template_fields WHERE template_id = %s ORDER BY sort_order, field_id
    """, (template_id,))
    return [{"var_name": r[0], "label": r[1], "field_type": r[2], "required": bool(r[3]),
             "default_value": r[4] or "", "options": [o for o in (r[5] or "").splitlines() if o]}
            for r in cur.fetchall()]


def save_template_fields(cur, template_id, fields):
    """Replaces the survey fields of a template."""

    cur.execute("DELETE FROM template_fields WHERE template_id = %s", (template_id,))
    for order, field in enumerate(fields):
        cur.execute("""
            INSERT INTO template_fields
            (template_id, var_name, label, field_type, required, default_value, options, sort_order)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (template_id, field["var_name"], field["label"], field["field_type"], field["required"],
              field["default_value"] or None, "\n".join(field["options"]) or None, order))
