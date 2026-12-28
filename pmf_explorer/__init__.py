"""pmf-explorer: Open-source parser, extractor, and web viewer for DiskGenius .pmf images."""

from .parser import PMFReader
from .fastlz import decompress as fastlz_decompress

__all__ = ["PMFReader", "fastlz_decompress"]
__version__ = "0.2.0"
