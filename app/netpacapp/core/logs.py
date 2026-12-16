"""Log files of NetPAC: netpac.log (root logger), scheduler.log and execution.log."""

import logging


class OneLineFormatter(logging.Formatter):
    """Writes every log record on one line: line breaks inside are escaped, so nobody can forge extra log lines."""

    def format(self, record):
        """Formats the record and escapes CR and LF."""

        return super().format(record).replace("\r", "\\r").replace("\n", "\\n")


class TracebackInfoFilter(logging.Filter):
    """Logging filter that keeps tracebacks out of the log file."""

    def __init__(self, clear=True):
        """Sets whether tracebacks are hidden (True) or restored (False)."""

        self.clear = clear

    def filter(self, record):
        """Hides or restores the traceback of a log record."""

        if self.clear:
            record._exc_info_hidden, record.exc_info = record.exc_info, None
            record.exc_text = None
        elif hasattr(record, "_exc_info_hidden"):
            record.exc_info = record._exc_info_hidden
            del record._exc_info_hidden
        return True


def sanitize_log(value) -> str:
    """Removes line breaks from a value so it can't forge extra log lines."""

    return str(value).replace('\n', ' ').replace('\r', ' ').strip()


logger = logging.getLogger()
file_handler = logging.FileHandler("/var/log/netpac/netpac.log", mode="a", encoding="utf-8")
logger.addHandler(file_handler)
logger.setLevel("INFO")
formatter = OneLineFormatter("{asctime} - {levelname} - {message}", style="{", datefmt="%Y-%m-%d %H:%M")
file_handler.setFormatter(formatter)
file_handler.addFilter(TracebackInfoFilter())

scheduler_logger = logging.getLogger('netpac_scheduler')
scheduler_logger.propagate = False
scheduler_handler = logging.FileHandler('/var/log/netpac/scheduler.log')
scheduler_handler.setFormatter(OneLineFormatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M'))
scheduler_logger.addHandler(scheduler_handler)
scheduler_logger.setLevel(logging.INFO)

exec_logger = logging.getLogger('netpac_execution')
exec_logger.propagate = False
exec_handler = logging.FileHandler('/var/log/netpac/execution.log')
exec_handler.setFormatter(OneLineFormatter('%(asctime)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M'))
exec_logger.addHandler(exec_handler)
exec_logger.setLevel(logging.INFO)

logging.getLogger('werkzeug').propagate = False
logging.getLogger('apscheduler').setLevel(logging.WARNING)
