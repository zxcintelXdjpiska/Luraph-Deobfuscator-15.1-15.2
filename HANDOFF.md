# Flow VM: состояние на 2026-12-08

## Продолжение этой сессии

- В CLI добавлен `--flow-scopes` (включает `--flow-dump`):
  `tools/flowvm_scopes.py`, `src/flow-vm-scopes.js`.
  AST и getter для 215 function sites сохраняют состояния замыканий; исправлена
  коллизия вставок при нескольких функциях в одном assignment (`;;` невалидно).
- Успешный результат: `output/flow.scopes-v3.luau.flowvm/`, 994 таблицы,
  `prototype.json`, `scopes.json`, `source.ast.json`. Root bytecode SHA-256
  прежний `ff18288b...`. Payload entry не запускался.
- `npm test`: 19/19. Добавлен реальный regression capture с проверкой root hash,
  function labels/native names, scope roots и удаления временного harness.
- Восстановлена история проблемы loadstring. Публичный FlowAuth loader и runtime
  скачаны в `output/flowauth.*.download.luau`; размер 900762, SHA-256 и Adler-32
  runtime проверены. `tools/download-flowauth.luau` сохраняет оба в workspace
  без компиляции/исполнения. Offline-проверка exact bytes прошла.
- `docs/FLOWAUTH_CAPTURE.md` описывает подтверждённые причины: proxyEnv не
  назначался loader, опечатки __index, изменение arity обёрткой, кэш compile.
  Ошибка с таблицей в живом REAL не подтверждена: MCP на localhost:3872 недоступен.
- Новый runtime распознан как Luraph v15. Попытка lift за 300 секунд завершилась
  deadline; результат `flowauth.runtime.analysis.luau` — ТОЛЬКО offline trace.
  Она показывает POST `/v1/auth/challenge`, но ответ сервера не получался.
  `HTTP 500, empty body` — моделируемая ошибка, не реальный ответ FlowAuth.
- Исследовательские файлы временно в `Temp/opencode/flowvm-*-dec08.*`.
  `flowvm-offline-dec08.py` восстанавливает функции по AST location + captured
  label; builtin/function identity кэшируется, верхние upvalues разделяются через
  общий Scope. Добавлены экспериментальные buffer.fill/copy/writestring,
  debug.info по функциям. Это не production decoder.
  `flowvm-lab/offline-dec08.json` содержит 57 dispatch visits root 0 до PC 61;
  затем nil index slot61 (его нет у root). Константы остаются lazy. Не считать
  полученные числа/строки правильной логикой: нужно доказать state/key.
  Критично: не глотать ошибки моделирования внутри pcall и не ломать идентичность
  функций/общие ячейки upvalues. Инструментирование больших интерпретаторов
  продолжает менять поведение внутренних helper и не считается доказанным.

Полная девиртуализация по-прежнему не завершена.

Исходный запрос: деобфусцировать приложенный `message.txt`, добавить отдельный
обработчик Flow VM в локальный Luraph-форк. История восстановлена из сессии
`ses_da9f0222affeiViunWIuEMADc4` («Flow VM для деобфускатора Luraph»).
Та сессия остановилась из-за лимита 100 ходов модели. Рабочая папка не является
Git-репозиторием; GitHub-форк не создавался.

## Что уже работает

- Статический frontend `src/flow-vm.js` / `tools/flowvm_static.py`: определение,
  AST-перепечать, корректное переименование bindings, каталог литералов.
- Новый `--flow-dump`: `src/flow-vm-bootstrap.js` и отдельное окружение
  `runtime/flowvm-bootstrap.luau`. Не меняет общий runtime Luraph.
- Bootstrap проходит с вычисленным fingerprint, без подстановки готового ключа.
  Причина прежнего E3: символические обёртки библиотек и несовпадение Roblox-типов,
  в частности Vector3. У CLI native vector нет Roblox-методов Dot/Cross/Magnitude.
  В адаптере float32 хранится в native vector, методы доступны через userdata,
  а гостевые type/typeof/rawequal согласованы с Vector3.
- Перехват выполняется до создания root closure и прерывает bootstrap ошибкой.
  Полезная точка входа не вызывается. Внутренние helper VM bootstrap выполняются.

## Вход и доказательства

Вход: `samples/flowvm-v15-c4052c40.luau`, 671361 байт.
SHA-256: `c4052c4032df79a0671272a4b68e4572474a5a8ed13ef4592987f04ce9548e80`.
Профиль привязан к этому хешу: нельзя применять номера slots к другому файлу.

Сохранённый успешный запуск:
`output/message.bootstrap-v2.luau.flowvm/`:

- `bootstrap.json`: 65 root instructions, 14 constants (13 lazy), 3 lazy children;
- `prototype.json`: типизированный граф из 64 таблиц, roots.prototype и roots.state;
- `root.bytecode.bin`: 780 байт, SHA-256
  `ff18288bc303c5c7e2f0bdddf104d1759ff8099072f743dceb5a6090700a900e`;
- `bootstrap.log`: перехваченный граф и ожидаемая остановка bootstrap.

Два существующих результата `message.bootstrap-v1` и `message.bootstrap-v2`
не перезаписывать: v1 хранит первый неуспешный перенос окружения, v2 — успешный.
Для нового запуска нужен новый `-o`; по умолчанию harness удаляется, для разбора
можно передать `--keep-harness`.

```powershell
npm test
node .\deob.js .\samples\flowvm-v15-c4052c40.luau --flow-dump --timeout 45 -o .\output\flow.next.luau
```

Проверка: все 10 тестов проходят. Они проверяют прежнюю статическую обработку,
отказ от выполнения неизвестного fingerprint, успешный bootstrap реального образца,
размер/хеш bytecode, отказ при несогласованном числе инструкций и очистку harness.

## Куда продолжать

`full_devirtualization` остаётся false. Не выдавать статическую VM или бинарный
дамп за восстановленный исходник. Чистая логика payload пока не получена.

Корневой proto (оригинальные slots):

| slot | значение |
| --- | --- |
| 26 | proto id = 0 |
| 65 | interpreter tag = 232 |
| 73 | instruction count = 65 |
| 29 | encrypted instruction buffer, 12 bytes per instruction |
| 11 / 63 | constants / constant tags |
| 54 | lazy child headers |
| 18 / 69 / 91 / 42 | множитель/состояние/ключи decoder |
| 72 / 39 | дополнительные таблицы состояния/переходов |
| 61 | optional operand extension; у root отсутствует |

Дети: id 1/2/3, lazy slot20=true, slot78=67/150/150,
slot89=3272470074/4293845715/2405158555, slot57 содержит buffer и смещение.

VM state (второй root графа) сохраняет helper stream slot119 (5365 байтов),
таблицы slot52, slot123 (S-box), slot8/115 и числовые ключи. Ключи строк в JSON
представлены как `{kind:"string",hex:...,bytes:...}`; таблицы — `{ref:id}`.
Функции помечены типом, тела брать из исходного AST, а не из дампа.

Точный hook текущего профиля:
`l_0IoI0=IIo1I(o010l,nil,{Ol010O0})`.
`oIOl[160]` — bootstrap; `oIOl[121]` — входная обёртка;
`IIo1I` — constructor closure; `I01I1` и `o00_I` — два крупных интерпретатора.
`oIOl[40]` — helper VM; `oIOl.o1lI_` — общий helper/десериализатор/decoder.

Следующая содержательная стадия: раскрывать lazy children/constants и строить CFG
с ключом на каждой дуге. Вызов lazy decoder константы с произвольно выбранным
ключом возвращал случайные doubles; это не правильные константы.
Добавление print в начало крупных интерпретаторов меняло bootstrap-состояние
и ломало смещения блоков: такая инструментализация ещё не доказана.
Глобально отключать проверки или подставлять ключи из предыдущего запуска нельзя
считать общей девиртуализацией.

## Дополнительная находка из прошлой сессии

Большой литерал slot169 — проверяемая source capsule, а не исходник payload.
Её прошлый исследовательский decoder находится во временной папке OpenCode
(`decode-flowvm-source.py`, `flowvm.ast.json`, `flowvm-lab/`); основной CLI от неё
не зависит. Он проверял checksum `0x18df0426`, распаковывал 457875 байт LZ4-like
данных и вставлял 7 строковых splice; получалось 670419 байт self-source,
SHA-256 `46d51fe7b514ca13a617ab5c09c9f6b4e4036d618c47af7f041edad9e1bb928a`.
Не называть эту копию полной деобфускацией.

## Позднейшая работа: 1134.txt

Экспортируемая функция образца `1134.txt` восстановлена отдельно от bootstrap:
`output/1134.payload.luau`. Lift этого прототипа не содержит ошибок и пропущенных
констант; 26 сравнений с оригинальным замыканием прошли. SHA-256 входа,
область результата и доказательства описаны в `docs/1134.md`.
`core/harness.py` синхронизирован с Node по нативным адаптерам и Unicode
graphemes. Общий набор расширен до 18 тестов. Flow VM bootstrap не менялся.
