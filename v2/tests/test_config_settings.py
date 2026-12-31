import logging
import os
import subprocess
import sys
from configparser import ConfigParser
from pathlib import Path

from dar_backup.config_settings import ConfigSettings
from dar_backup.exceptions import ConfigSettingsError
from dar_backup.manager import validate_manager_mount
from dar_backup.mounts import get_mount_identity
import pytest

pytestmark = pytest.mark.unit









def write_config(
    path,
    base_dir,
    *,
    misc_overrides=None,
    dir_overrides=None,
    age_overrides=None,
    par2_overrides=None,
    extra_sections=None,
):
    config = ConfigParser()
    config["MISC"] = {
        "LOGFILE_LOCATION": str(base_dir / "dar-backup.log"),
        "MAX_SIZE_VERIFICATION_MB": "20",
        "MIN_SIZE_VERIFICATION_MB": "0",
        "NO_FILES_VERIFICATION": "5",
        "COMMAND_TIMEOUT_SECS": "30",
    }
    config["DIRECTORIES"] = {
        "BACKUP_DIR": str(base_dir / "backups"),
        "BACKUP.D_DIR": str(base_dir / "backup.d"),
        "TEST_RESTORE_DIR": str(base_dir / "restore"),
    }
    config["AGE"] = {
        "DIFF_AGE": "30",
        "INCR_AGE": "15",
    }
    config["PAR2"] = {
        "ERROR_CORRECTION_PERCENT": "5",
        "ENABLED": "true",
    }

    if misc_overrides:
        config["MISC"].update(misc_overrides)
    if dir_overrides:
        config["DIRECTORIES"].update(dir_overrides)
    if age_overrides:
        config["AGE"].update(age_overrides)
    if par2_overrides:
        config["PAR2"].update(par2_overrides)
    if extra_sections:
        for section, values in extra_sections.items():
            if section in config:
                config[section].update(values)
            else:
                config[section] = values

    with open(path, "w") as handle:
        config.write(handle)
    return path


# ---------------------------------------------------------------------------
# Metrics database location safety
# ---------------------------------------------------------------------------

def test_metrics_db_path_outside_backup_dir_is_accepted(tmp_path: Path) -> None:
    """Accept a metrics database beside the configuration file.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    metrics_db_path = tmp_path / "config" / "dar-backup-metrics.db"
    config_path = write_config(
        tmp_path / "good.conf",
        tmp_path,
        misc_overrides={"METRICS_DB_PATH": str(metrics_db_path)},
    )

    config = ConfigSettings(str(config_path))

    assert config.metrics_db_path == str(metrics_db_path)


def test_backup_mount_expectations_are_parsed(tmp_path: Path) -> None:
    """Load optional backup mount source and filesystem identity fields.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    config_path = write_config(
        tmp_path / "mount.conf",
        tmp_path,
        dir_overrides={
            "BACKUP_DIR_MOUNT_SOURCE": "server:/export/backups",
            "BACKUP_DIR_MOUNT_FSTYPE": "nfs4",
        },
    )

    config = ConfigSettings(str(config_path))

    assert config.backup_dir_mount_source == "server:/export/backups"
    assert config.backup_dir_mount_fstype == "nfs4"


@pytest.mark.parametrize("key", ["BACKUP_DIR_MOUNT_SOURCE", "BACKUP_DIR_MOUNT_FSTYPE"])
def test_backup_mount_expectation_empty_value_raises_config_error(
    tmp_path: Path,
    key: str,
) -> None:
    """Reject an explicitly configured but empty mount identity field.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
        key: Configuration key to make empty.

    Returns:
        None.

    Raises:
        AssertionError: If the empty value is accepted.
    """
    config_path = write_config(
        tmp_path / "empty-mount.conf",
        tmp_path,
        dir_overrides={key: ""},
    )

    with pytest.raises(ConfigSettingsError, match=f"{key} must not be empty"):
        ConfigSettings(str(config_path))


def test_manager_mount_expectations_are_parsed_without_path_expansion(
    tmp_path: Path,
) -> None:
    """Load manager identity fields without treating the source as a path.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    manager_dir = tmp_path / "manager"
    config_path = write_config(
        tmp_path / "manager-mount.conf",
        tmp_path,
        dir_overrides={
            "MANAGER_DB_DIR": str(manager_dir),
            "MANAGER_DB_DIR_MOUNT_SOURCE": "$LITERAL_SERVER:/catalogs",
            "MANAGER_DB_DIR_MOUNT_FSTYPE": "nfs4",
        },
    )

    config = ConfigSettings(str(config_path))

    assert config.manager_db_dir == str(manager_dir)
    assert config.manager_db_dir_mount_source == "$LITERAL_SERVER:/catalogs"
    assert config.manager_db_dir_mount_fstype == "nfs4"


def test_manager_mount_validation_accepts_matching_identity(tmp_path: Path) -> None:
    """Accept standalone manager access to the expected catalog mount.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    manager_dir = tmp_path / "manager"
    manager_dir.mkdir()
    identity = get_mount_identity(str(manager_dir))
    config_path = write_config(
        tmp_path / "manager-valid.conf",
        tmp_path,
        dir_overrides={
            "MANAGER_DB_DIR": str(manager_dir),
            "MANAGER_DB_DIR_MOUNT_SOURCE": identity.source,
            "MANAGER_DB_DIR_MOUNT_FSTYPE": identity.filesystem_type,
        },
    )

    error = validate_manager_mount(ConfigSettings(str(config_path)))

    assert error is None


def test_manager_mount_validation_rejects_wrong_identity(tmp_path: Path) -> None:
    """Reject standalone manager access to an unexpected catalog mount.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    manager_dir = tmp_path / "manager"
    manager_dir.mkdir()
    config_path = write_config(
        tmp_path / "manager-invalid.conf",
        tmp_path,
        dir_overrides={
            "MANAGER_DB_DIR": str(manager_dir),
            "MANAGER_DB_DIR_MOUNT_SOURCE": "source-that-cannot-match",
        },
    )

    error = validate_manager_mount(ConfigSettings(str(config_path)))

    assert error is not None
    assert "MANAGER_DB_DIR mount identity mismatch" in error


@pytest.mark.parametrize(
    ("section", "mount_key", "expected_directory_key"),
    [
        ("DIRECTORIES", "MANAGER_DB_DIR_MOUNT_SOURCE", "MANAGER_DB_DIR"),
        ("PAR2", "PAR2_DIR_MOUNT_SOURCE", "PAR2_DIR"),
        ("media-files", "PAR2_DIR_MOUNT_SOURCE", "PAR2_DIR"),
    ],
)
def test_mount_expectation_without_associated_directory_raises_config_error(
    tmp_path: Path,
    section: str,
    mount_key: str,
    expected_directory_key: str,
) -> None:
    """Reject mount identity settings detached from their directory setting.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
        section: Configuration section receiving the orphan setting.
        mount_key: Mount identity key to configure.
        expected_directory_key: Directory key required in the same scope.

    Returns:
        None.

    Raises:
        AssertionError: If the orphan mount identity is accepted.
    """
    overrides = {mount_key: "server:/missing"}
    if section == "DIRECTORIES":
        config_path = write_config(
            tmp_path / "orphan-mount.conf",
            tmp_path,
            dir_overrides=overrides,
        )
    elif section == "PAR2":
        config_path = write_config(
            tmp_path / "orphan-mount.conf",
            tmp_path,
            par2_overrides=overrides,
        )
    else:
        config_path = write_config(
            tmp_path / "orphan-mount.conf",
            tmp_path,
            extra_sections={section: overrides},
        )

    with pytest.raises(ConfigSettingsError, match=expected_directory_key):
        ConfigSettings(str(config_path))


def test_metrics_db_path_with_backup_prefix_is_accepted(tmp_path: Path) -> None:
    """Accept a sibling whose name merely shares the backup path prefix.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    metrics_db_path = tmp_path / "backups-metrics" / "metrics.db"
    config_path = write_config(
        tmp_path / "good-prefix.conf",
        tmp_path,
        misc_overrides={"METRICS_DB_PATH": str(metrics_db_path)},
    )

    config = ConfigSettings(str(config_path))

    assert config.metrics_db_path == str(metrics_db_path)


@pytest.mark.parametrize(
    "metrics_relative_path",
    [
        ".",
        "metrics.db",
        "monitoring/metrics.db",
        "../backups/metrics.db",
    ],
)
def test_metrics_db_path_inside_backup_dir_raises_config_error(
    tmp_path: Path,
    metrics_relative_path: str,
) -> None:
    """Reject direct, nested, and normalized backup-directory descendants.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
        metrics_relative_path: Unsafe metrics path relative to BACKUP_DIR.

    Returns:
        None.

    Raises:
        AssertionError: If ConfigSettings does not reject the unsafe path.
    """
    backup_dir = tmp_path / "backups"
    metrics_db_path = backup_dir / metrics_relative_path
    config_path = write_config(
        tmp_path / "unsafe.conf",
        tmp_path,
        misc_overrides={"METRICS_DB_PATH": str(metrics_db_path)},
    )

    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))

    message = str(exc_info.value)
    assert "METRICS_DB_PATH" in message
    assert "BACKUP_DIR" in message
    assert "mount" in message.lower()
    assert "dar-backup.conf" in message


def test_metrics_db_path_symlink_into_backup_dir_raises_config_error(
    tmp_path: Path,
) -> None:
    """Reject an existing symlink that disguises a path below BACKUP_DIR.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If ConfigSettings does not reject the symlinked path.
    """
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    metrics_alias = tmp_path / "metrics-alias"
    metrics_alias.symlink_to(backup_dir, target_is_directory=True)
    config_path = write_config(
        tmp_path / "unsafe-symlink.conf",
        tmp_path,
        misc_overrides={"METRICS_DB_PATH": str(metrics_alias / "metrics.db")},
    )

    with pytest.raises(ConfigSettingsError, match="must not be inside BACKUP_DIR"):
        ConfigSettings(str(config_path))


def test_config_settings_missing_file_raises(tmp_path):
    missing = tmp_path / "missing.conf"
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(missing))
    assert "not found" in str(exc_info.value).lower()


def test_config_settings_invalid_par2_enabled_value_raises(tmp_path):
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        par2_overrides={"ENABLED": "maybe"},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "invalid boolean value" in str(exc_info.value).lower()


def test_config_settings_optional_bool_invalid_raises(tmp_path):
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        par2_overrides={"PAR2_RUN_VERIFY": "maybe"},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    message = str(exc_info.value).lower()
    assert "invalid boolean value" in message
    assert "par2_run_verify" in message


def test_config_settings_optional_regex_invalid_raises(tmp_path):
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides={"RESTORETEST_EXCLUDE_REGEX": "["},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "invalid regex" in str(exc_info.value).lower()


def test_config_settings_optional_csv_list_parses(tmp_path):
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={
            "RESTORETEST_EXCLUDE_PREFIXES": "tmp, , cache,",
            "RESTORETEST_EXCLUDE_SUFFIXES": ".bak,  , .tmp",
        },
    )
    settings = ConfigSettings(str(config_path))
    assert settings.restoretest_exclude_prefixes == ["tmp", "cache"]
    assert settings.restoretest_exclude_suffixes == [".bak", ".tmp"]


def test_config_settings_optional_regex_compiles_case_insensitive(tmp_path):
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"RESTORETEST_EXCLUDE_REGEX": "Temp"},
    )
    settings = ConfigSettings(str(config_path))
    assert settings.restoretest_exclude_regex is not None
    assert settings.restoretest_exclude_regex.search("tempfile") is not None


def test_config_settings_expands_paths_and_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_BASE", str(tmp_path / "envbase"))
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        dir_overrides={"BACKUP_DIR": "$TEST_BASE/backups"},
        misc_overrides={"LOGFILE_LOCATION": "$TEST_BASE/logs/dar-backup.log"},
        par2_overrides={"PAR2_RATIO_FULL": "12"},
        extra_sections={
            "DIRECTORIES": {"MANAGER_DB_DIR": "~/manager-db"},
        },
    )
    settings = ConfigSettings(str(config_path))
    assert settings.backup_dir == os.path.expandvars("$TEST_BASE/backups")
    assert settings.logfile_location == os.path.expandvars("$TEST_BASE/logs/dar-backup.log")
    assert settings.manager_db_dir == os.path.expanduser("~/manager-db")  # path expansion now applies to declared fields
    assert settings.par2_ratio_full == 12
    assert settings.logfile_max_bytes == 26214400
    assert settings.command_capture_max_bytes == 102400


def test_get_par2_config_overrides_run_verify_and_enabled(tmp_path):
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        par2_overrides={"PAR2_RUN_VERIFY": "yes"},
        extra_sections={
            "media": {
                "PAR2_RUN_VERIFY": "no",
                "PAR2_ENABLED": "false",
                "PAR2_RATIO_DIFF": "7",
            }
        },
    )
    settings = ConfigSettings(str(config_path))
    par2_config = settings.get_par2_config("media")
    assert par2_config["par2_run_verify"] is False
    assert par2_config["par2_enabled"] is False
    assert par2_config["par2_ratio_diff"] == 7


def test_get_par2_config_invalid_run_verify_value_raises(tmp_path):
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        extra_sections={"media": {"PAR2_RUN_VERIFY": "bad"}},
    )
    settings = ConfigSettings(str(config_path))
    with pytest.raises(ConfigSettingsError) as exc_info:
        settings.get_par2_config("media")
    assert "par2_run_verify" in str(exc_info.value).lower()


def test_config_settings_repr_omits_none_fields(tmp_path):
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        extra_sections={"DIRECTORIES": {"MANAGER_DB_DIR": "/tmp/db"}},
    )
    settings = ConfigSettings(str(config_path))
    output = repr(settings)
    assert "config_file=" in output
    assert "manager_db_dir='/tmp/db'" in output  # declared field with non-None value appears in repr
    assert "par2_dir" not in output               # par2_dir is None so still absent


def test_config_settings_absolute_lock_dir_is_accepted(tmp_path: Path) -> None:
    """An absolute configured lock directory must be exposed to the application.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
    """
    lock_dir = tmp_path / "locks"
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"LOCK_DIR": str(lock_dir)},
    )

    settings = ConfigSettings(str(config_path))

    assert settings.lock_dir == str(lock_dir)


def test_config_settings_relative_lock_dir_raises(tmp_path: Path) -> None:
    """A relative lock-directory setting must fail configuration validation.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
    """
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"LOCK_DIR": "relative/locks"},
    )

    with pytest.raises(ConfigSettingsError, match="must be absolute"):
        ConfigSettings(str(config_path))


def test_config_settings_env_lock_dir_overrides_config_with_real_subprocess(
    tmp_path: Path,
) -> None:
    """The environment override must win in an isolated real Python process.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
    """
    configured_lock_dir = tmp_path / "configured-locks"
    environment_lock_dir = tmp_path / "environment-locks"
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"LOCK_DIR": str(configured_lock_dir)},
    )
    result_path = tmp_path / "resolved-lock-dir.txt"
    child_script = (
        "import sys\n"
        "from pathlib import Path\n"
        "from dar_backup.config_settings import ConfigSettings\n"
        "settings = ConfigSettings(sys.argv[1])\n"
        "Path(sys.argv[2]).write_text(settings.lock_dir or '', encoding='utf-8')\n"
    )
    child_environment = os.environ.copy()
    child_environment["DAR_BACKUP_LOCK_DIR"] = str(environment_lock_dir)

    completed = subprocess.run(
        [sys.executable, "-c", child_script, str(config_path), str(result_path)],
        capture_output=True,
        text=True,
        check=False,
        env=child_environment,
    )

    assert completed.returncode == 0, completed.stderr
    assert result_path.read_text(encoding="utf-8") == str(environment_lock_dir)


def test_config_settings_env_timeout_overrides_config(tmp_path, monkeypatch):
    config_path = write_config(tmp_path / "cfg.conf", tmp_path, misc_overrides={"COMMAND_TIMEOUT_SECS": "30"})
    monkeypatch.setenv("DAR_BACKUP_COMMAND_TIMEOUT_SECS", "120")
    settings = ConfigSettings(str(config_path))
    assert settings.command_timeout_secs == 120


def test_config_settings_restrict_child_environment_defaults_false(tmp_path, monkeypatch):
    """Strict child-environment filtering is opt-in and disabled by default."""
    monkeypatch.delenv("DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT", raising=False)
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)

    settings = ConfigSettings(str(config_path))

    assert settings.restrict_child_environment is False


def test_config_settings_restrict_child_environment_env_default_true(tmp_path, monkeypatch):
    """The standalone environment override can enable strict mode by default."""
    monkeypatch.setenv("DAR_BACKUP_RESTRICT_CHILD_ENVIRONMENT", "true")
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)

    settings = ConfigSettings(str(config_path))

    assert settings.restrict_child_environment is True


@pytest.mark.parametrize("value,expected", [("false", False), ("true", True)])
def test_config_settings_restrict_child_environment_parses_bool(tmp_path, value, expected):
    """RESTRICT_CHILD_ENVIRONMENT accepts true and false config values."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"RESTRICT_CHILD_ENVIRONMENT": value},
    )

    settings = ConfigSettings(str(config_path))

    assert settings.restrict_child_environment is expected


def test_config_settings_restrict_child_environment_rejects_invalid(tmp_path):
    """RESTRICT_CHILD_ENVIRONMENT rejects values outside the boolean contract."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"RESTRICT_CHILD_ENVIRONMENT": "sometimes"},
    )

    with pytest.raises(ConfigSettingsError):
        ConfigSettings(str(config_path))


@pytest.mark.parametrize(
    "env_value,expected",
    [
        ("-1", -1),
        ("300", 300),
    ],
)
def test_config_settings_env_timeout_valid_values(tmp_path, monkeypatch, env_value, expected):
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)
    monkeypatch.setenv("DAR_BACKUP_COMMAND_TIMEOUT_SECS", env_value)
    settings = ConfigSettings(str(config_path))
    assert settings.command_timeout_secs == expected


@pytest.mark.parametrize(
    "env_value",
    [
        "0",
        "banana",
        "",
        "  ",
    ],
)
def test_config_settings_env_timeout_invalid_values_raise(tmp_path, monkeypatch, env_value):
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)
    monkeypatch.setenv("DAR_BACKUP_COMMAND_TIMEOUT_SECS", env_value)
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "dar_backup_command_timeout_secs" in str(exc_info.value).lower()


@pytest.mark.parametrize(
    "section,key,value",
    [
        ("MISC", "COMMAND_CAPTURE_MAX_BYTES", "not-an-int"),
        ("MISC", "LOGFILE_MAX_BYTES", "not-an-int"),
        ("MISC", "LOGFILE_BACKUP_COUNT", "not-an-int"),
        ("PAR2", "PAR2_RATIO_FULL", "not-an-int"),
    ],
)
def test_config_settings_invalid_optional_ints_raise(tmp_path, section, key, value):
    misc_overrides = None
    par2_overrides = None
    if section == "MISC":
        misc_overrides = {key: value}
    if section == "PAR2":
        par2_overrides = {key: value}

    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides=misc_overrides,
        par2_overrides=par2_overrides,
    )

    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    message = str(exc_info.value).lower()
    assert "not-an-int" in message
    assert key.lower() in message


# ---------------------------------------------------------------------------
# Range validation — DIFF_AGE, INCR_AGE, ERROR_CORRECTION_PERCENT
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("diff_age", [0, -1])
def test_config_settings_diff_age_out_of_range_raises(tmp_path, diff_age):
    """
    DIFF_AGE = 0 would delete every DIFF backup immediately;
    negative values silently disable cleanup. Both must be rejected.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        age_overrides={"DIFF_AGE": str(diff_age)},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "diff_age" in str(exc_info.value).lower()


@pytest.mark.parametrize("incr_age", [0, -1])
def test_config_settings_incr_age_out_of_range_raises(tmp_path, incr_age):
    """
    INCR_AGE = 0 would delete every INCR backup immediately;
    negative values silently disable cleanup. Both must be rejected.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        age_overrides={"INCR_AGE": str(incr_age)},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "incr_age" in str(exc_info.value).lower()


@pytest.mark.parametrize("percent", [-1, 0, 91, 100])
def test_config_settings_error_correction_percent_out_of_range_raises(tmp_path, percent):
    """
    ERROR_CORRECTION_PERCENT = 0 produces PAR2 files with no redundancy;
    values above 90 are capped at our policy limit. All must be caught at
    config load time.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        par2_overrides={"ERROR_CORRECTION_PERCENT": str(percent)},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "error_correction_percent" in str(exc_info.value).lower()


@pytest.mark.parametrize("diff_age,incr_age", [(1, 1), (30, 15), (365, 180)])
def test_config_settings_valid_age_values_load_cleanly(tmp_path, diff_age, incr_age):
    """Boundary and typical values for DIFF_AGE and INCR_AGE must be accepted."""
    config_path = write_config(
        tmp_path / "good.conf",
        tmp_path,
        age_overrides={"DIFF_AGE": str(diff_age), "INCR_AGE": str(incr_age)},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.diff_age == diff_age
    assert cfg.incr_age == incr_age


@pytest.mark.parametrize("percent", [1, 5, 50, 90])
def test_config_settings_valid_error_correction_percent_loads_cleanly(tmp_path, percent):
    """Boundary and typical values for ERROR_CORRECTION_PERCENT must be accepted."""
    config_path = write_config(
        tmp_path / "good.conf",
        tmp_path,
        par2_overrides={"ERROR_CORRECTION_PERCENT": str(percent)},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.error_correction_percent == percent


# ---------------------------------------------------------------------------
# NO_FILES_VERIFICATION range validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("count", [0, -1])
def test_config_settings_no_files_verification_out_of_range_raises(tmp_path, count):
    """
    NO_FILES_VERIFICATION = 0 or negative means the restore test selects no files
    and passes vacuously — silently wrong, so it must be rejected at config load time.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides={"NO_FILES_VERIFICATION": str(count)},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "no_files_verification" in str(exc_info.value).lower()


@pytest.mark.parametrize("count", [1, 5, 100])
def test_config_settings_no_files_verification_valid_values_load_cleanly(tmp_path, count):
    """Boundary and typical values for NO_FILES_VERIFICATION must be accepted."""
    config_path = write_config(
        tmp_path / "good.conf",
        tmp_path,
        misc_overrides={"NO_FILES_VERIFICATION": str(count)},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.no_files_verification == count


def test_config_settings_restoretest_sampling_absent_preserves_defaults(tmp_path: Path) -> None:
    """Leave legacy fixed-count configurations in their opt-out state.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    config_path = write_config(tmp_path / "legacy.conf", tmp_path)

    config = ConfigSettings(str(config_path))

    assert config.restoretest_percent is None
    assert config.restoretest_max_files == 100
    assert config.restoretest_cover_slices is False


def test_config_settings_restoretest_sampling_valid_values_load(tmp_path: Path) -> None:
    """Load valid percentage, cap, and slice-coverage settings.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.
    """
    config_path = write_config(
        tmp_path / "sampling.conf",
        tmp_path,
        misc_overrides={
            "RESTORETEST_PERCENT": "0.1",
            "RESTORETEST_MAX_FILES": "250",
            "RESTORETEST_COVER_SLICES": "true",
        },
    )

    config = ConfigSettings(str(config_path))

    assert config.restoretest_percent == 0.1
    assert config.restoretest_max_files == 250
    assert config.restoretest_cover_slices is True


@pytest.mark.parametrize("percent", ["0", "-0.1", "100.1", "nan", "inf"])
def test_config_settings_restoretest_percent_invalid_value_raises(
    tmp_path: Path,
    percent: str,
) -> None:
    """Reject percentages that cannot describe a finite non-empty sample.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.
        percent: Invalid percentage text.

    Returns:
        None.

    Raises:
        AssertionError: If invalid percentage configuration is accepted.
    """
    config_path = write_config(
        tmp_path / "bad-percent.conf",
        tmp_path,
        misc_overrides={"RESTORETEST_PERCENT": percent},
    )

    with pytest.raises(ConfigSettingsError, match="RESTORETEST_PERCENT"):
        ConfigSettings(str(config_path))


def test_config_settings_restoretest_cap_below_fixed_minimum_raises(tmp_path: Path) -> None:
    """Prevent percentage mode from reducing the established fixed minimum.

    Args:
        tmp_path: Isolated filesystem directory provided by pytest.

    Returns:
        None.

    Raises:
        AssertionError: If a cap below NO_FILES_VERIFICATION is accepted.
    """
    config_path = write_config(
        tmp_path / "bad-cap.conf",
        tmp_path,
        misc_overrides={
            "NO_FILES_VERIFICATION": "5",
            "RESTORETEST_PERCENT": "1",
            "RESTORETEST_MAX_FILES": "4",
        },
    )

    with pytest.raises(ConfigSettingsError, match="NO_FILES_VERIFICATION"):
        ConfigSettings(str(config_path))


# ---------------------------------------------------------------------------
# COMMAND_TIMEOUT_SECS range validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("timeout", [0, -2])
def test_config_settings_command_timeout_secs_out_of_range_raises(tmp_path, timeout):
    """
    COMMAND_TIMEOUT_SECS = 0 silently becomes an actual 0-second timeout (instant-failing
    every PREREQ/POSTREQ script); values other than -1 that are <= 0 make no sense.
    Must be rejected at config load time, mirroring the env-var override's own rule.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides={"COMMAND_TIMEOUT_SECS": str(timeout)},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "command_timeout_secs" in str(exc_info.value).lower()


@pytest.mark.parametrize("timeout", [-1, 1, 86400])
def test_config_settings_command_timeout_secs_valid_values_load_cleanly(tmp_path, timeout):
    """-1 (disabled) and any positive value for COMMAND_TIMEOUT_SECS must be accepted."""
    config_path = write_config(
        tmp_path / "good.conf",
        tmp_path,
        misc_overrides={"COMMAND_TIMEOUT_SECS": str(timeout)},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.command_timeout_secs == timeout


# ---------------------------------------------------------------------------
# MAX_SIZE_VERIFICATION_MB / MIN_SIZE_VERIFICATION_MB range validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("max_mb", [0, -1])
def test_config_settings_max_size_verification_mb_out_of_range_raises(tmp_path, max_mb):
    """
    MAX_SIZE_VERIFICATION_MB <= 0 makes the restore-test size-range filter match no
    files — the same silent-vacuous-pass risk NO_FILES_VERIFICATION already guards against.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides={"MAX_SIZE_VERIFICATION_MB": str(max_mb)},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "max_size_verification_mb" in str(exc_info.value).lower()


def test_config_settings_min_size_verification_mb_negative_raises(tmp_path):
    """MIN_SIZE_VERIFICATION_MB must not be negative."""
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides={"MIN_SIZE_VERIFICATION_MB": "-1"},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "min_size_verification_mb" in str(exc_info.value).lower()


def test_config_settings_min_greater_than_max_size_verification_mb_raises(tmp_path):
    """
    MIN_SIZE_VERIFICATION_MB > MAX_SIZE_VERIFICATION_MB is an impossible range — no file
    could ever match — and must be rejected rather than silently starving the restore-test
    candidate pool.
    """
    config_path = write_config(
        tmp_path / "bad.conf",
        tmp_path,
        misc_overrides={
            "MAX_SIZE_VERIFICATION_MB": "10",
            "MIN_SIZE_VERIFICATION_MB": "20",
        },
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    assert "min_size_verification_mb" in str(exc_info.value).lower()
    assert "max_size_verification_mb" in str(exc_info.value).lower()


@pytest.mark.parametrize("min_mb,max_mb", [(0, 20), (0, 1), (5, 5), (1, 100)])
def test_config_settings_valid_size_verification_range_loads_cleanly(tmp_path, min_mb, max_mb):
    """Boundary and typical MIN/MAX_SIZE_VERIFICATION_MB combinations must be accepted."""
    config_path = write_config(
        tmp_path / "good.conf",
        tmp_path,
        misc_overrides={
            "MAX_SIZE_VERIFICATION_MB": str(max_mb),
            "MIN_SIZE_VERIFICATION_MB": str(min_mb),
        },
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.max_size_verification_mb == max_mb
    assert cfg.min_size_verification_mb == min_mb


# ---------------------------------------------------------------------------
# Age warning thresholds
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("diff_age", [366, 500])
def test_config_settings_diff_age_high_loads_cleanly(tmp_path, diff_age):
    """DIFF_AGE above 365 is valid; the config must load with the supplied value."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        age_overrides={"DIFF_AGE": str(diff_age)},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.diff_age == diff_age


@pytest.mark.parametrize("incr_age", [32, 90])
def test_config_settings_incr_age_high_loads_cleanly(tmp_path, incr_age):
    """INCR_AGE above 31 is valid; the config must load with the supplied value."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        age_overrides={"INCR_AGE": str(incr_age)},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.incr_age == incr_age


# ---------------------------------------------------------------------------
# RESTORE_OWNERSHIP config setting
# ---------------------------------------------------------------------------

def test_config_settings_restore_ownership_yes(tmp_path):
    """RESTORE_OWNERSHIP = yes is parsed as True."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"RESTORE_OWNERSHIP": "yes"},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.restore_ownership is True


def test_config_settings_restore_ownership_no(tmp_path):
    """RESTORE_OWNERSHIP = no is parsed as False."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"RESTORE_OWNERSHIP": "no"},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.restore_ownership is False


def test_config_settings_restore_ownership_missing_defaults_false(tmp_path):
    """When RESTORE_OWNERSHIP is absent from the config, it defaults to False.

    This preserves backward-compatible behaviour for existing users who do not
    have the key in their config file.
    """
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)
    cfg = ConfigSettings(str(config_path))
    assert cfg.restore_ownership is False


def test_config_settings_restore_ownership_invalid_value_raises(tmp_path):
    """An invalid value for RESTORE_OWNERSHIP raises ConfigSettingsError."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"RESTORE_OWNERSHIP": "maybe"},
    )
    with pytest.raises(ConfigSettingsError):
        ConfigSettings(str(config_path))


# ---------------------------------------------------------------------------
# _get_config_value — tested via the public interface
# ---------------------------------------------------------------------------

def test_get_config_value_returns_default_when_key_absent(tmp_path):
    """Absent optional key returns the supplied default without error."""
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)
    cfg = ConfigSettings(str(config_path))
    assert cfg.command_capture_max_bytes == 102400  # default from OPTIONAL_CONFIG_FIELDS


def test_get_config_value_converts_present_key(tmp_path):
    """A present optional key is read, stripped, and converted correctly."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"COMMAND_CAPTURE_MAX_BYTES": "  204800  "},
    )
    cfg = ConfigSettings(str(config_path))
    assert cfg.command_capture_max_bytes == 204800


def test_get_config_value_raises_with_key_and_bad_value_in_message(tmp_path):
    """Conversion failure names both the key and the offending value."""
    config_path = write_config(
        tmp_path / "cfg.conf",
        tmp_path,
        misc_overrides={"LOGFILE_MAX_BYTES": "not-a-number"},
    )
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(config_path))
    message = str(exc_info.value).lower()
    assert "logfile_max_bytes" in message
    assert "not-a-number" in message


# ---------------------------------------------------------------------------
# Error-handling quality — clear messages, no swallowed exceptions
# ---------------------------------------------------------------------------

def test_config_settings_malformed_file_raises_clear_message(tmp_path):
    """A config file with no section headers produces a ConfigSettingsError naming the file."""
    bad_config = tmp_path / "bad.conf"
    bad_config.write_text("key_without_section = value\n")
    with pytest.raises(ConfigSettingsError) as exc_info:
        ConfigSettings(str(bad_config))
    assert str(bad_config) in str(exc_info.value)


def test_config_settings_unreadable_file_raises_clear_message(tmp_path):
    """A config file that exists but cannot be read raises ConfigSettingsError with a clear message."""
    import os as _os
    if _os.getuid() == 0:
        pytest.skip("running as root: permission bits are not enforced")
    config_path = write_config(tmp_path / "locked.conf", tmp_path)
    _os.chmod(config_path, 0o000)
    try:
        with pytest.raises(ConfigSettingsError) as exc_info:
            ConfigSettings(str(config_path))
        message = str(exc_info.value).lower()
        # configparser.read() silently skips unreadable files; the check at
        # __post_init__ catches the empty-loaded-files case via RuntimeError.
        assert "not found" in message or "unreadable" in message or str(config_path) in str(exc_info.value)
    finally:
        _os.chmod(config_path, 0o644)


def test_config_settings_memory_error_propagates_not_swallowed(tmp_path, monkeypatch):
    """MemoryError must not be caught and re-wrapped as ConfigSettingsError.

    MemoryError is a subclass of Exception, so the old catch-all would have
    disguised it as a config error. This test verifies the new handlers let
    it propagate so the OS/interpreter can handle it correctly.
    """
    import configparser as _cp
    original_read = _cp.ConfigParser.read

    def raise_memory_error(self, *args, **kwargs):
        raise MemoryError("simulated out-of-memory")

    # Monkeypatching is the only way to trigger MemoryError reliably in tests.
    monkeypatch.setattr(_cp.ConfigParser, "read", raise_memory_error)
    config_path = write_config(tmp_path / "cfg.conf", tmp_path)
    with pytest.raises(MemoryError):
        ConfigSettings(str(config_path))
