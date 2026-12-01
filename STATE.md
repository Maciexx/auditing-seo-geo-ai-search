# Stan projektu — 2026-12-01

- Agent: Codex; gałąź codex/google-ai-clicks-ctr.
- Zadanie: aktualny skill SoftwareHut i rozszerzenie Google Search AI o kliknięcia i CTR.
- CTR wyliczany z zgodnych sum; walidacja źródeł, braków i zer; porównania pełnych miesięcy.
- Szablony i instrukcje PL/EN zaktualizowane; branding i protokół pomiarów w tej wersji.
- Testy: 702 passed; Ruff, mypy (61 plików), validate_skill i granica publikacji OK.
- Bezpieczeństwo: Semgrep 229 reguł / 230 plików; 11 trafień przejrzanych, bez wyciszeń; Gitleaks drzewo bez wycieków.
- Następny krok: skan historii commitu, push gałęzi i PR do codex/google-search-guidance.
- Bez danych klienta, raportów, sekretów i lokalnych notatek w publikacji.
- Poprzednie lokalne decyzje i notatki zachowane w aktywnym checkoutcie; nie są częścią tego zadania.
- Do decyzji Macieja: scalenie po przeglądzie PR; master pozostaje bez zmian.
