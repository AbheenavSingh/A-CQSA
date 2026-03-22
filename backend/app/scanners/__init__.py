from .base import BaseScanner, BanditScanner, SemgrepScanner

class ScannerFactory:
    """
    Strategy Pattern: Returns the appropriate scanners 
    based on the target language.
    """
    _registry = {
        "python": [BanditScanner, SemgrepScanner],
        "javascript": [SemgrepScanner],
        "java": [SemgrepScanner],
        "cpp": [SemgrepScanner],
        "go": [SemgrepScanner],
    }

    @classmethod
    def get_scanners(cls, language: str):
        """Returns a list of scanner instances for the given language."""
        scanner_classes = cls._registry.get(language.lower(), [SemgrepScanner])
        return [sc() for sc in scanner_classes]

    @classmethod
    def register(cls, language: str, scanner_class):
        """Register a new scanner for a language (extensibility)."""
        if language not in cls._registry:
            cls._registry[language] = []
        cls._registry[language].append(scanner_class)
