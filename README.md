# Security Lab

Defensive security tooling: HTTP surface probe (`defense_probe`) and optional Wuilt storefront login automation (`pylod`). Includes a small GUI (`gui_launcher.py`) and `run.bat` on Windows.

**Use only on systems you own or have explicit permission to test.**

## Quick start

```bash
pip install -r requirements.txt
python -m defense_probe --url https://example.com/ --i-am-authorized -o report.json
```

Windows GUI: double-click `run.bat` or `python gui_launcher.py`.

## License

Use responsibly and in compliance with applicable laws and terms of service.
