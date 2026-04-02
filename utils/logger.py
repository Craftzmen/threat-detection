"""Simple logging utility for the application."""

from __future__ import annotations

from datetime import datetime
from enum import Enum


class LogLevel(str, Enum):
    """Supported logging levels."""

    INFO = "INFO"
    ERROR = "ERROR"
    WARNING = "WARNING"
    DEBUG = "DEBUG"


class Logger:
    """
    Simple print-based logger with configurable log levels.
    
    Attributes:
        name: Logger name (typically module name).
        level: Minimum log level to display.
    """
    
    def __init__(self, name: str, level: LogLevel = LogLevel.INFO) -> None:
        """
        Initialize logger.
        
        Args:
            name: Logger name (typically __name__).
            level: Minimum log level to display.
        """
        self.name = name
        self.level = level
        self.level_order = {
            LogLevel.DEBUG: 0,
            LogLevel.INFO: 1,
            LogLevel.WARNING: 2,
            LogLevel.ERROR: 3,
        }

    def _should_log(self, level: LogLevel) -> bool:
        """Check if message should be logged based on level."""
        current_level = self.level_order.get(self.level, 1)
        message_level = self.level_order.get(level, 1)
        return message_level >= current_level

    def _format_message(self, level: LogLevel, message: str) -> str:
        """Format log message with timestamp, level, and logger name."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        return f"[{timestamp}] [{level.value:<7}] [{self.name}] {message}"

    def log(self, level: LogLevel, message: str) -> None:
        """Log a message at the requested level."""
        if self._should_log(level):
            print(self._format_message(level, message))

    def info(self, message: str) -> None:
        """Log an info message."""
        self.log(LogLevel.INFO, message)

    def error(self, message: str) -> None:
        """Log an error message."""
        self.log(LogLevel.ERROR, message)

    def warning(self, message: str) -> None:
        """Log a warning message."""
        self.log(LogLevel.WARNING, message)

    def debug(self, message: str) -> None:
        """Log a debug message."""
        self.log(LogLevel.DEBUG, message)
