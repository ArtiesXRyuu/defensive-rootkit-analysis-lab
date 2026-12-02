# Part 04 synthetic manifest and IOC fixtures

The integration tests create physically separate temporary baseline and current directories. The fixed inputs are empty bytes, ASCII abc, ordinary text, UTF-8 text, repeated binary bytes, and zero-filled boundary inputs. The baseline/current scenario makes one addition, removal, modification and unchanged file. Nothing uses a system file, private data, or a threat feed.

The JSON catalogs are project-authored. The positive and expired records use the standard SHA-256 value of ASCII abc. The invalid and duplicate catalogs are intentional validation fixtures. Play back with an explicit UTC evaluation time and copy the catalog into the dedicated temporary record directory described in the [input policy](../../docs/file-integrity.md).
