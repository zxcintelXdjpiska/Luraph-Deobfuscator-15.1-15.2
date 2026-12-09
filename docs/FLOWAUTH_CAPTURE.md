# Получение FlowAuth и проблема перехвата loadstring

На 2026-12-08 публичный loader
`https://flowauth.net/v1/loaders/e2b3d9f2142ed654c07d394042140cfd.lua`
успешно скачан без его выполнения. Копия: `output/flowauth.loader.download.luau`.
В нём 10219 байт; SHA-256:
`3858e6f0183b21caa0cfd287ec9791cb385a0924978b6dc3df3388c27ce5139b`.

Runtime из его `local url` также скачан HTTP 200:
`output/flowauth.runtime.download.luau`, 900762 байта,
SHA-256 `cf84dad267b23f94815c3c9cec1392a5b4977fffbfd0c32603d8e3131b0ec1af`,
Adler-32 `2600555695`. Размер, SHA из URL и checksum из loader совпали.
Манифест: `output/flowauth.download.json`.

## Сохранение в workspace

Запустить целиком `tools/download-flowauth.luau`. Он записывает
`flowauth-<timestamp>-loader.lua` и `flowauth-<timestamp>-runtime.lua` через
`writefile`; папку workspace выбирает исполнитель. Ни один скачанный файл
не компилируется и не запускается. URL runtime извлекается из loader, чтобы
не хранить устаревший адрес. Перед сохранением runtime проверяется размер.

Проверка в локальном Luau с настоящими байтами двух ответов подтвердила:
ровно два запроса, корректное декодирование URL и точную запись обоих тел.
Живой REAL недоступен: MCP `http://127.0.0.1:3872/mcp` не отвечает.

## Что было неверно в старых примерах

1. В последнем присланном примере proxyEnv создавался, но загруженная функция
   не получала его через setfenv. Поэтому её loadstring не обращался к proxy.
   `_index` также должен быть `__index`; `function(, key)` синтаксически неверно.
2. Обёртка `function(chunk, ...) return old(chunk, ...) end` превращает вызов
   без аргументов в вызов с одним nil. Ошибки этих вызовов различаются.
   Передача через `function(...) return old(...) end` сохраняет число аргументов.
3. Простая замена `getgenv().loadstring` не меняет ранее сохранённые ссылки.
   В скачанном loader есть `local compile=loadstring` на строке 8; runtime
   компилируется через эту ссылку на строках 78/82.
4. Запись writefile без pcall может остановить компиляцию при ошибке записи.
5. Хук сохраняет вход компилятора. Если этот вход обфусцирован, файл тоже будет
   обфусцированным. VM не обязана передавать чистый payload обратно в loadstring.

Ошибка со скриншота «ожидалась строка, получена таблица» не установлена как
ошибка самого loadstring. Loader заканчивается `return runtime(credential)`
на строке 178: исключение внутри runtime также показывает этот кадр в стеке.
Точную несовместимость newcclosure в REAL нельзя подтвердить без живого запуска.

## Что установил offline-разбор runtime

CLI распознаёт этот runtime как Luraph v15. Трасса
`output/flowauth.runtime.analysis.luau` показывает запрос
`POST https://flowauth.net/v1/auth/challenge` и служебную телеметрию.
Запросы в этом прогоне моделировались, настоящих запросов к auth API не было.
Сообщение `HTTP 500, empty body` означает отсутствие заданного ответа в модели,
а не подтверждённую ошибку сервера FlowAuth. Полный lift завершился по deadline;
`flowauth.runtime.analysis.lift-selection.json` сохраняет этот факт.

Загрузка runtime не даёт исходник защищённого игрового payload. Для пути после
challenge нужен фактический ответ штатной авторизованной сессии. Скачанный
runtime всё ещё содержит VM; созданная трасса не является полной деобфускацией.
