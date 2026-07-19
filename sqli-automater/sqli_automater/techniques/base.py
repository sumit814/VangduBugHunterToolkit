"""Base class for SQL injection techniques."""

from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Tuple, Generator
from dataclasses import dataclass

from ..core.requester import Requester
from ..core.injector import Injector, InjectionPoint
from ..core.response import ResponseAnalyzer


@dataclass
class TechniqueResult:
    """Result from a technique test."""
    vulnerable: bool
    payload: str
    confidence: float
    dbms: Optional[str]
    details: Dict


class BaseTechnique(ABC):
    """Abstract base class for injection techniques."""

    name: str = "Base"
    risk_level: int = 1  # 1-3, higher = more risky

    def __init__(self, requester: Requester, injector: Injector,
                 response_analyzer: ResponseAnalyzer, dbms: str = None):
        self.requester = requester
        self.injector = injector
        self.response_analyzer = response_analyzer
        self.target_dbms = dbms
        self.baseline_response = None
        self.baseline_time: float = 0

    def set_baseline(self, response, time: float):
        """Set baseline response for comparison."""
        self.baseline_response = response
        self.baseline_time = time
        self.response_analyzer.set_baseline(response)

    def make_request(self, point: InjectionPoint, payload: str) -> Tuple[any, float]:
        """Make a request with injected payload."""
        req = self.injector.build_request(point, payload)
        return self.requester.request(
            method=req['method'],
            url=req['url'],
            data=req['data'],
            headers=req['headers'],
            cookies=req['cookies']
        )

    @abstractmethod
    def get_payloads(self) -> Generator[str, None, None]:
        """Generate payloads for this technique."""
        pass

    @abstractmethod
    def test(self, point: InjectionPoint) -> Optional[TechniqueResult]:
        """Test injection point with this technique."""
        pass

    def get_dbms_specific_payloads(self, dbms: str) -> List[str]:
        """Get DBMS-specific payloads. Override in subclasses."""
        return []

    @staticmethod
    def wrap_payload(payload: str, prefix: str = "", suffix: str = "") -> str:
        """Wrap payload with prefix and suffix."""
        return f"{prefix}{payload}{suffix}"

    @staticmethod
    def get_closures() -> List[Tuple[str, str]]:
        """Get common SQL closure combinations."""
        return [
            ("", ""),
            ("'", ""),
            ('"', ""),
            ("')", ""),
            ("'))", ""),
            ("' ", "-- -"),
            ('" ', "-- -"),
            ("')) ", "-- -"),
            (") ", "-- -"),
        ]
