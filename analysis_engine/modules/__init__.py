"""Registry of passive analysis modules. The orchestrator runs every module that applies."""

from analysis_engine.modules.access_control import AccessControlModule
from analysis_engine.modules.auth_session import AuthSessionModule
from analysis_engine.modules.base import AnalysisModule
from analysis_engine.modules.injection import InjectionModule
from analysis_engine.modules.server import ServerModule
from analysis_engine.modules.web_api import WebApiModule

MODULES: dict[str, AnalysisModule] = {m.id: m for m in (
    AccessControlModule(), InjectionModule(), AuthSessionModule(), ServerModule(), WebApiModule(),
)}

__all__ = ["MODULES", "AnalysisModule"]
