import json
import subprocess

from blacklight.models.scheduled_task import (
    ScheduledTaskActionSnapshot,
    ScheduledTaskRepetitionSnapshot,
    ScheduledTaskSnapshot,
    ScheduledTaskTriggerSnapshot,
    ScheduledTaskValueQuerySnapshot,
)


class ScheduledTaskCollectorError(Exception):
    """Raised when scheduled task collection fails."""


_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$results = foreach ($task in (
    Get-ScheduledTask -ErrorAction Stop |
        Sort-Object TaskPath, TaskName
)) {
    $actions = @(
        foreach ($action in $task.Actions) {
            [PSCustomObject]@{
                ActionType = [string]$action.CimClass.CimClassName
                ActionId = $action.Id

                Execute = $action.Execute
                Arguments = $action.Arguments
                WorkingDirectory = $action.WorkingDirectory

                ClassId = $action.ClassId
                Data = $action.Data
            }
        }
    )

    $triggers = @(
        foreach ($trigger in $task.Triggers) {
            $repetition = $null

            if ($null -ne $trigger.Repetition) {
                $repetition = [PSCustomObject]@{
                    Interval = $trigger.Repetition.Interval
                    Duration = $trigger.Repetition.Duration
                    StopAtDurationEnd = (
                        $trigger.Repetition.StopAtDurationEnd
                    )
                }
            }

            $valueQueries = @()

            if ($null -ne $trigger.ValueQueries) {
                $valueQueries = @(
                    foreach ($query in $trigger.ValueQueries) {
                        [PSCustomObject]@{
                            Name = $query.Name
                            Value = $query.Value
                        }
                    }
                )
            }

            [PSCustomObject]@{
                TriggerType = [string]$trigger.CimClass.CimClassName

                Enabled = $trigger.Enabled
                StartBoundary = $trigger.StartBoundary
                EndBoundary = $trigger.EndBoundary
                ExecutionTimeLimit = $trigger.ExecutionTimeLimit
                TriggerId = $trigger.Id

                Repetition = $repetition

                Delay = $trigger.Delay
                RandomDelay = $trigger.RandomDelay
                UserId = $trigger.UserId

                Subscription = $trigger.Subscription
                ValueQueries = $valueQueries

                StateChange = $(
                    if ($null -ne $trigger.StateChange) {
                        [string]$trigger.StateChange
                    }
                    else {
                        $null
                    }
                )

                DaysInterval = $trigger.DaysInterval
                DaysOfWeek = $trigger.DaysOfWeek
                WeeksInterval = $trigger.WeeksInterval
            }
        }
    )

    [PSCustomObject]@{
        TaskPath = $task.TaskPath
        TaskName = $task.TaskName

        State = $(
            if ($null -ne $task.State) {
                [string]$task.State
            }
            else {
                $null
            }
        )

        Author = $task.Author

        PrincipalUser = $task.Principal.UserId
        LogonType = $(
            if ($null -ne $task.Principal.LogonType) {
                [string]$task.Principal.LogonType
            }
            else {
                $null
            }
        )
        RunLevel = $(
            if ($null -ne $task.Principal.RunLevel) {
                [string]$task.Principal.RunLevel
            }
            else {
                $null
            }
        )

        Enabled = $task.Settings.Enabled
        Hidden = $task.Settings.Hidden

        Actions = $actions
        Triggers = $triggers
    }
}

$results | ConvertTo-Json -Depth 8 -Compress
"""


def _optional_string(
    value,
    field_name: str,
) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        raise ScheduledTaskCollectorError(
            f"{field_name} must be a string or null."
        )

    if not value.strip():
        return None

    return value


def _required_string(
    value,
    field_name: str,
) -> str:
    result = _optional_string(
        value,
        field_name,
    )

    if result is None:
        raise ScheduledTaskCollectorError(
            f"{field_name} is required."
        )

    return result


def _optional_bool(
    value,
    field_name: str,
) -> bool | None:
    if value is None:
        return None

    if not isinstance(value, bool):
        raise ScheduledTaskCollectorError(
            f"{field_name} must be a boolean or null."
        )

    return value


def _optional_int(
    value,
    field_name: str,
) -> int | None:
    if value is None:
        return None

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise ScheduledTaskCollectorError(
            f"{field_name} must be an integer or null."
        )

    return value


def _as_records(
    value,
    field_name: str,
) -> list[dict]:
    if value is None:
        return []

    if isinstance(value, dict):
        return [value]

    if isinstance(value, list):
        if not all(
            isinstance(item, dict)
            for item in value
        ):
            raise ScheduledTaskCollectorError(
                f"{field_name} must contain objects."
            )

        return value

    raise ScheduledTaskCollectorError(
        f"{field_name} must be an object or array."
    )


def _parse_action(
    record: dict,
) -> ScheduledTaskActionSnapshot:
    return ScheduledTaskActionSnapshot(
        action_type=_required_string(
            record.get("ActionType"),
            "ActionType",
        ),
        action_id=_optional_string(
            record.get("ActionId"),
            "ActionId",
        ),
        execute=_optional_string(
            record.get("Execute"),
            "Execute",
        ),
        arguments=_optional_string(
            record.get("Arguments"),
            "Arguments",
        ),
        working_directory=_optional_string(
            record.get("WorkingDirectory"),
            "WorkingDirectory",
        ),
        class_id=_optional_string(
            record.get("ClassId"),
            "ClassId",
        ),
        data=_optional_string(
            record.get("Data"),
            "Data",
        ),
    )


def _parse_repetition(
    record,
) -> ScheduledTaskRepetitionSnapshot | None:
    if record is None:
        return None

    if not isinstance(record, dict):
        raise ScheduledTaskCollectorError(
            "Repetition must be an object or null."
        )

    return ScheduledTaskRepetitionSnapshot(
        interval=_optional_string(
            record.get("Interval"),
            "Repetition.Interval",
        ),
        duration=_optional_string(
            record.get("Duration"),
            "Repetition.Duration",
        ),
        stop_at_duration_end=_optional_bool(
            record.get("StopAtDurationEnd"),
            "Repetition.StopAtDurationEnd",
        ),
    )


def _parse_value_query(
    record: dict,
) -> ScheduledTaskValueQuerySnapshot:
    return ScheduledTaskValueQuerySnapshot(
        name=_required_string(
            record.get("Name"),
            "ValueQuery.Name",
        ),
        value=_required_string(
            record.get("Value"),
            "ValueQuery.Value",
        ),
    )


def _parse_trigger(
    record: dict,
) -> ScheduledTaskTriggerSnapshot:
    value_queries = tuple(
        _parse_value_query(item)
        for item in _as_records(
            record.get("ValueQueries"),
            "ValueQueries",
        )
    )

    return ScheduledTaskTriggerSnapshot(
        trigger_type=_required_string(
            record.get("TriggerType"),
            "TriggerType",
        ),
        enabled=_optional_bool(
            record.get("Enabled"),
            "Trigger.Enabled",
        ),
        start_boundary=_optional_string(
            record.get("StartBoundary"),
            "StartBoundary",
        ),
        end_boundary=_optional_string(
            record.get("EndBoundary"),
            "EndBoundary",
        ),
        execution_time_limit=_optional_string(
            record.get("ExecutionTimeLimit"),
            "ExecutionTimeLimit",
        ),
        trigger_id=_optional_string(
            record.get("TriggerId"),
            "TriggerId",
        ),
        repetition=_parse_repetition(
            record.get("Repetition")
        ),
        delay=_optional_string(
            record.get("Delay"),
            "Delay",
        ),
        random_delay=_optional_string(
            record.get("RandomDelay"),
            "RandomDelay",
        ),
        user_id=_optional_string(
            record.get("UserId"),
            "UserId",
        ),
        subscription=_optional_string(
            record.get("Subscription"),
            "Subscription",
        ),
        value_queries=value_queries,
        state_change=_optional_string(
            record.get("StateChange"),
            "StateChange",
        ),
        days_interval=_optional_int(
            record.get("DaysInterval"),
            "DaysInterval",
        ),
        days_of_week=_optional_int(
            record.get("DaysOfWeek"),
            "DaysOfWeek",
        ),
        weeks_interval=_optional_int(
            record.get("WeeksInterval"),
            "WeeksInterval",
        ),
    )


def _parse_task(
    record: dict,
) -> ScheduledTaskSnapshot:
    actions = tuple(
        _parse_action(item)
        for item in _as_records(
            record.get("Actions"),
            "Actions",
        )
    )

    triggers = tuple(
        _parse_trigger(item)
        for item in _as_records(
            record.get("Triggers"),
            "Triggers",
        )
    )

    return ScheduledTaskSnapshot(
        task_path=_required_string(
            record.get("TaskPath"),
            "TaskPath",
        ),
        task_name=_required_string(
            record.get("TaskName"),
            "TaskName",
        ),
        state=_optional_string(
            record.get("State"),
            "State",
        ),
        author=_optional_string(
            record.get("Author"),
            "Author",
        ),
        principal_user=_optional_string(
            record.get("PrincipalUser"),
            "PrincipalUser",
        ),
        logon_type=_optional_string(
            record.get("LogonType"),
            "LogonType",
        ),
        run_level=_optional_string(
            record.get("RunLevel"),
            "RunLevel",
        ),
        enabled=_optional_bool(
            record.get("Enabled"),
            "Enabled",
        ),
        hidden=_optional_bool(
            record.get("Hidden"),
            "Hidden",
        ),
        actions=actions,
        triggers=triggers,
    )


def collect_scheduled_tasks(
) -> tuple[ScheduledTaskSnapshot, ...]:
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, UnicodeError) as exc:
        raise ScheduledTaskCollectorError(
            "Unable to launch scheduled task collection."
        ) from exc

    if result.returncode != 0:
        message = result.stderr.strip()

        raise ScheduledTaskCollectorError(
            message
            or "Scheduled task collection failed."
        )

    raw = result.stdout.strip()

    if not raw:
        return ()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScheduledTaskCollectorError(
            "Scheduled task collection returned invalid JSON."
        ) from exc

    records = _as_records(
        data,
        "Scheduled tasks",
    )

    tasks = tuple(
        _parse_task(record)
        for record in records
    )

    return tuple(
        sorted(
            tasks,
            key=lambda task: (
                task.task_path.casefold(),
                task.task_name.casefold(),
            ),
        )
    )
