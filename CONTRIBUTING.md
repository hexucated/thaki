# Contributing

AI tools change their storage often, so reports of new or moved files are very welcome.

**Never commit or attach real evidence.** Use made-up data.

## Add an artifact

1. Add a line to `CATALOG` in `thaki.py`: ID, tool, category, path regex, parser name, forensic value. The first match wins, so put specific rules above general ones.
2. If no parser fits, write `p_<name>(c)`. Report records with `c.prompt`, `c.call`, `c.result`, `c.say` or `c.ev`. Open databases only with `c.sqlite()`, which works on a copy.
3. Add the path to the UAC artifact and the KAPE target in `collectors/`. Take SQLite files with their `-wal`.
4. Add a small example and a check to `tests/test_thaki.py`.
5. Rebuild the table in `ARTIFACTS.md` with `python3 thaki.py catalog`, keeping the text at the top of the file.

## Run the checks

```
python3 tests/test_thaki.py
python3 tests/check_collectors.py      # needs PyYAML
```
