# sigscan — поиск учебной сигнатуры в файлах и ZIP

Проект для практической работы «Поиск сигнатуры в файлах архива». Сканер ищет точную байтовую строку `TMP{VIRUS}`, проверяет обычные файлы, каталоги, ZIP и вложенные ZIP в памяти. Он не распаковывает архивы на диск и не меняет проверяемые файлы.

## Сборка в VS Code (Windows)

Нужны CMake 3.20+, Git и компилятор C++17 (MinGW-w64 или MSVC). Открой в VS Code папку `sigscan_cpp`, затем в терминале выполни:

```powershell
cmake -S . -B build
cmake --build build --config Release
```

При первой сборке CMake скачает miniz из официального репозитория. Нужен доступ к интернету.

## Примеры запуска в PowerShell

```powershell
.\build\Release\sigscan.exe .\samples_v01.zip
.\build\Release\sigscan.exe .\unpacked --sig 'TMP{VIRUS}' --report .\report.csv
.\build\Release\sigscan.exe .\samples_v01.zip --depth 3 --report .\report.csv
.\build\Release\sigscan.exe --help
```

Если выбран генератор MinGW, exe может лежать в `build\sigscan.exe`.

Код завершения: `0` — совпадений нет; `1` — сигнатура найдена; `2` — ошибка запуска или сканирования.

## Материалы для заданий 1–3

` samples_v01.zip` — выданный учебный вариант. Для ручного исследования распакуй его отдельно и выполняй команды из методички в PowerShell. Каталог `unpacked` для сканирования можно создать так:

```powershell
Expand-Archive .\samples_v01.zip .\unpacked -Force
```

Сравни список совпадений программы с таблицей 1 методички. Не публикуй архив с реальными личными файлами: этот комплект — учебный.
