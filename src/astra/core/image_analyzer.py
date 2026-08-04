"""Safe structural analysis for common image formats."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict


class ImageAnalyzer:
    """Extract basic image structure without rendering or executing content."""

    def analyze(self, path: str) -> Dict[str, Any]:
        p = Path(path)

        try:
            data = p.read_bytes()
        except OSError as exc:
            return {"error": f"Image analysis failed: {exc}"}

        structure: Dict[str, Any] = {}
        metadata: Dict[str, Any] = {}

        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            structure, metadata = self._png(data)

        elif data.startswith(b"\xff\xd8\xff"):
            structure = {
                "format": "JPEG",
                "signature_valid": True,
            }
            metadata = {
                "format": "JPEG",
                "size_bytes": len(data),
            }

        elif data.startswith((b"GIF87a", b"GIF89a")) and len(data) >= 10:
            width, height = struct.unpack("<HH", data[6:10])
            structure = {
                "format": "GIF",
                "signature_valid": True,
            }
            metadata = {
                "format": "GIF",
                "width": width,
                "height": height,
                "size_bytes": len(data),
            }

        elif (
            data.startswith(b"RIFF")
            and len(data) >= 12
            and data[8:12] == b"WEBP"
        ):
            structure = {
                "format": "WebP",
                "signature_valid": True,
            }
            metadata = {
                "format": "WebP",
                "size_bytes": len(data),
            }

        elif data.startswith(b"BM"):
            structure = {
                "format": "BMP",
                "signature_valid": True,
            }
            metadata = {
                "format": "BMP",
                "size_bytes": len(data),
            }

        else:
            return {"error": "Image signature not recognized."}

        return {
            "structure": structure,
            "metadata": metadata,
            "capabilities": [],
            "findings": [],
        }

    def _png(self, data: bytes):
        chunks = []
        offset = 8

        while offset + 12 <= len(data):
            length = struct.unpack(">I", data[offset:offset + 4])[0]
            chunk_type = data[offset + 4:offset + 8].decode(
                "ascii", errors="replace"
            )

            chunks.append({
                "type": chunk_type,
                "length": length,
                "offset": offset,
            })

            offset += 12 + length

            if chunk_type == "IEND":
                break

        metadata = {
            "format": "PNG",
            "size_bytes": len(data),
        }

        if len(data) >= 24 and data[12:16] == b"IHDR":
            width, height = struct.unpack(">II", data[16:24])
            metadata["width"] = width
            metadata["height"] = height

            if len(data) >= 29:
                metadata["bit_depth"] = data[24]
                metadata["color_type"] = data[25]
                metadata["compression_method"] = data[26]
                metadata["filter_method"] = data[27]
                metadata["interlace_method"] = data[28]

        structure = {
            "format": "PNG",
            "signature_valid": True,
            "chunk_count": len(chunks),
            "chunks": chunks[:200],
            "has_iend": any(c["type"] == "IEND" for c in chunks),
        }

        return structure, metadata
