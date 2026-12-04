# DuckDB compatibility fixture

`duckdb-1.5.6.duckdb` contains one synthetic JACS document. It was created by
DuckDB `v1.5.6 (Variegata) 069cc9f9b5`, using its default storage format, before
opening it with the upgraded adapter. The integration test copies it before use.

Fixture SHA-256: `f2500d70eff585bf6165855229132c9b88c39e42366a4d35a6fca4d1c7f41cdd`.

To recreate the data with the original engine:

```sh
duckdb-1.5.6 duckdb-1.5.6.duckdb < duckdb-1.5.6.sql
```

Use a new output path. Physical database bytes may differ across regenerations.
The CLI came from the official [DuckDB v1.5.6 release](https://github.com/duckdb/duckdb/releases/tag/v1.5.6):
`duckdb_cli-osx-arm64.gz`, verified against the release asset SHA-256
`7f19ac71f0a4bde308a247ac556d93ee95c03adc327ec85eeab9113294f11dd5` before execution.

The tests check both reading/appending to this older file and the persisted
storage version of newly created files. The adapter pins `v1.0.0` compatibility,
the previous default, as described in DuckDB's [storage compatibility documentation](https://duckdb.org/docs/2.0/internals/storage#setting-the-storage-compatibility).
