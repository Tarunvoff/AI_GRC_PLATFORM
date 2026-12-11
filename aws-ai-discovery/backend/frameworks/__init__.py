"""Threat Intelligence Framework Registry, Mapping, and L0-L4 Coverage."""

from backend.frameworks.mapper import CoverageCalculator, CoverageCell, FrameworkMapper, FrameworkMapping
from backend.frameworks.registry import FrameworkDefinition, FrameworkEntry, FrameworkRegistry

__all__ = [
    "CoverageCalculator",
    "CoverageCell",
    "FrameworkDefinition",
    "FrameworkEntry",
    "FrameworkMapper",
    "FrameworkMapping",
    "FrameworkRegistry",
]
