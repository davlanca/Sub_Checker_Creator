# План проекта: Sub_Checker_Creator → VPN с обходом блокировок (РФ)

> Это **журнал прогресса**. Правило работы: обновляй этот файл по ходу —
> отмечай выполненные цели (`[x]`), записывай проблемы и что нужно исправить,
> чтобы при сжатии контекста и в будущем было видно, на каком этапе мы и где
> что сделано.

## Цель

Приложение-VPN (Android + Android TV + ПК), которое берёт серверы из
`final_best.txt` и даёт пользователю:
- обновление списка серверов кнопкой;
- подключение с пингом/скоростью и авто-переключением на лучший живой;
- тумблер «Обход блокировок» (аналог Hiddify, но с **собственным пулом фронтов**
  вместо фиксированного WARP; WARP/AmneziaWG — только последняя ступень).

Пользователь подтвердил схему (см. «Согласованная логика приложения»).

---

## Согласованная логика приложения (схема — ПОДТВЕРЖДЕНА)

1. **«Обновить сервера»** — тянет `final_best.txt` (+ `front_pool.txt`) из репо,
   показывает количество загруженных («загружено», не «доступно»).
2. **«Подключиться» (тумблер ВЫКЛ)** — пингует серверы напрямую с телефона,
   лучшие по пингу/скорости поднимает вверх, авто-подключается к лучшему,
   при смерти сервера фоново переключается на следующий.
3. **Тумблер ВКЛ (до «Подключиться»)** — приложение сначала поднимает **фронт**
   из пула (по порядку → лучший живой; если пул мёртв → WARP/AmneziaWG),
   затем **через этот фронт** пингует и ранжирует серверы из `final_best.txt`
   (включая SS/протоколы, не работающие из РФ напрямую).

### Отображение
- Тумблер ВЫКЛ: показываем только `ru_direct` (SS и `ru_chain` скрыты).
- Тумблер ВКЛ: показываем все, с пометкой «через обход» у `ru_chain`.

### Ранжирование
- Тумблер ВЫКЛ: пинг с телефона напрямую.
- Тумблер ВКЛ: пинг **через выбранный фронт** (правильные цифры для реального юза).

---

## Архитектура: две сущности

| Сущность | Файл | Что это | Роль |
|---|---|---|---|
| **Фронт-пул** | `front_pool.txt` | 10–20 стелс-серверов (reality/ws+tls/grpc+tls/hy2/tuic), реально отвечающих из РФ. | «Проводник» для выхода из РФ. Не целевой сервер. |
| **Целевой список** | `final_best.txt` | ~150 серверов с метками. | Серверы, которые юзер реально использует. |

### Метки сервера в `final_best.txt`
- `ru_direct` — работает из РФ напрямую (без обхода).
- `ru_chain` — из РФ напрямую не открывается, работает только через фронт (SS и т.п.).

---

## План по чекеру (этап 1 — ПЕРЕДЕЛКА ЧЕКЕРА)

- [x] `front_pool.txt`: стелс-серверы, живые из US **и** не подтверждённо блокированные
      из РФ (ru_ok True/None; False выкидывается), капка 20. Обновляется каждый
      прогон, только живые. Коммит `713b41a38`.
      - bootstrap: при первом прогоне с чистого чекаута файла ещё нет, поэтому
        `_collect_chain_fronts` падает на final_all.txt/final.txt (для chain_pass
        на локальной RU-машине это приемлемо — повторные прогоны уже используют
        закоммиченный front_pool.txt).
- [x] `final_best.txt`: топ 150 по качеству, direct-from-RU первыми (по пингу/скорости),
      затем chain-only. Категория:
      - **direct** — ru_ok не False И стелс-протокол (не в `_CHAIN_TRANSPORTS`);
      - **chain** — ru_ok=False (TCP-блок из РФ) ЛИБО протокол из {ss,kcp,ws,grpc,http,h2,tcp}
        (TSPU режет по протоколу даже если порт отвечает).
      Порядок в файле = качество (best-first), не пересортировывается транспортом.
      Коммит `713b41a38`.
- [ ] RU-проверка кандидатов через check-host RU-ноды: доработана (бюджет 300 с),
      но рат-лимиты остаются — приложение должно полагаться на `ru_ok` метки
      и фронт-блок, а не на «жив из US.
- [x] Проверка `ru_chain` через фронты: `chain_pass`/`_chain_probe` связаны с
      пулом — `_collect_chain_fronts` теперь первым берёт `front_pool.txt`.
- [x] Интеграция в `main()`: `build_ru_validated_files(FIN_CONF, RESULTS)` вызывается
      после final_all.txt и ДО строгой обрезки FIN_CONF (нужен полный список
      живых, в т.ч. заблокированные для chain-категории).
- [ ] Приложение получает корректный RU-валидированный список без RU-прогона —
      зависит от этапа 2.

### Уже сделано в чекере (сохранить)
- [x] sing-box миграция (коммит `0a095f838`).
- [x] Ранжирование/дедуп `final.txt`/`final_all.txt` (fixed `NameError`, `dedup_configs`).
- [x] `results.json` консистентен с файлами.
- [x] `RU_CHECK_TIME_BUDGET` — RU-фаза жёстко ограничена по времени.
- [x] `chain_pass` + `_chain_probe` (detour через фронт) — валидировано.
- [x] `-X theirs` + backoff в инкрементальном publisher.
- [x] Общий concurrency group для workflow (без гонок).

---

## План по приложению (этап 2 — ОЖИДАЕТ ПУТЬ К ИСХОДНИКАМ)

- [ ] Получить у пользователя путь к исходному коду приложения.
- [ ] Изучить код, понять стек (Android/TV/ПК), как сейчас грузится список.
- [ ] Загрузка `final_best.txt` + `front_pool.txt` кнопкой «Обновить сервера».
- [ ] Пинг/ранжирование + авто-переключение на лучший (тумблер выкл — напрямую).
- [ ] Тумблер «Обход блокировок»: подъём фронта (пул → WARP/AmneziaWG),
      пинг/detour через фронт, метки «через обход».
- [ ] Фоновый failover при смерти активного сервера/фронта.

---

## Проблемы и открытые вопросы (журнал)

- [P] **Rат-лимиты check-host.net** на RU-проверке всех серверов с US-раннера.
      Идея: RU-проверять только топ-кандидатов (~300), а не все 1240; возможен
      локальный RU-прогон на машине пользователя для полной точности.
- [P] **US-раннер не видит РФ** → правду о «работает из РФ» даёт только
      RU-точка (check-host ноды / локальный прогон). Приложение должно
      опираться на RU-валидированный список.
- [P] **Время прогона**: цель ≤ 30 мин; сейчас ~8–10 мин основной + RU-фаза
      (бюджет 300 с). Наблюдать за реальным временем после доработки.

## Итоги исследования приложения (путь: `C:\Users\GOD\AndroidStudioProjects\GoldVPN1_6`)

Стек: Kotlin Android, пакет `com.goldvpn.app`, ядро — форк **hiddify-sing-box** (`io.nekohasekai.libbox`),
tun-режим. Приложение уже сильно продвинутое:

- `SubscriptionParser.buildParsed()` собирает конфиг sing-box: outbound'ы `srv-N` (lazy,
  каждый валидируется `Libbox.checkConfig`), **balancer `lowest`** (strategy lowest-delay,
  tolerance 30/0.2) и **selector `proxy`** (default=lowest). Route final=proxy,
  DNS 1.1.1.1, `experimental.monitoring` — ядро само urlTest-ит все outbound'ы при
  старте + каждые 10 минут (keep_top answering=true), UrlTest таймаут ~5с, 10 воркеров.
- `SubscriptionRepository.refresh()`: тянет **одну** подписку (URL из Firebase RTDB
  `servers/source_url`, оверрайд `BuildConfig.SOURCE_URL_OVERRIDE`/local.properties
  `goldvpn.sourceUrl`), парсит, кэширует в `AppPrefs.rawSubscription`.
- `VpnController`: CommandClient (writeGroups) → пинги/страны/стратегия lowest live,
  автовыбор + автопереключение при смерти (balancer сам), ручной выбор, ping-кэш между
  запусками, `ServerStatus.alive = tested && delay in (0..2000)`.
- `MainActivity`: кнопка питания (VpnService.prepare → connect), кнопка «Обновить»
  (`refreshServers`), split tunneling, Settings. Список строк `item_server_row`,
  авто-строка `__auto__`, сортировка по пингу.
- **Чего НЕТ** (нужно для этапа 2): загрузка второго файла `front_pool.txt`; тумблер
  «Обход блокировок»; цепочка детур-фронт (detour в sing-box) в конфиге; скрытие
  chain-only (SS) при выключенном тумблере.

## План реализации этапа 2 (приложение)

Слои:
1. **Данные `Models`**: `ServerInfo.chainOnly` (bool: SS/DPI-блок → нужен обход);
   `ServerStatus` уже есть alive/delay. `ParsedSubscription` дополнительно несёт
   метаданные фронтов (или отдельный `FrontPool`).
2. **`SubscriptionParser`**: вход = текст `final_best.txt` + текст `front_pool.txt`.
   Строит конфиг с флагом `bypass: bool`:
   - outbound'ы фронтов `front-0..N` (валидация), группа **balancer `front-lowest`**
     (или `urltest`; выбранная живая фронта);
   - цели: при `bypass=true` каждый таргет `srv-N` получает `detour: "front-lowest"`
     (через best front), при `false` — как сейчас (direct);
   - selector `proxy` / balancer `lowest` ссылаются только на активный набор
     (только direct или только chain), чтобы monitoring НЕ тестировал вдвое больше.
   - `srv-N` (chain) маркер в ServerInfo.chainOnly по протоколу: ss/kcp/ws/grpc/http/h2/tcp.
3. **`SubscriptionRepository`**: два URL — `final_best.txt` (основной) и `front_pool.txt`;
   фронт-URL выводится из основного (подмена имени файла) либо отдельное поле
   Firebase/оверрайд. Оба кэшируются. Пустой/бедный пул → bypass-функция отключается
   (или WARP-fallback, которого пока нет).
4. **`VpnController`**: хранит флаг bypass; переключение тумблера → пересборка конфига
   из закэшированных текстов + рестарт ядра; `applySubscription` учитывает chainOnly
   при скрытии (тумблер выкл → SS скрыты из списка и из пинга).
5. **UI**: тумблер «Обход блокировок» (activity_main.xml или settings), строка списка
   показывает «через обход» бейдж у chainOnly. Кнопка «Обновить» тянет оба файла,
   показывает «загружено N».
- [ ] **WARP/AmneziaWG fallback — ОТЛОЖЕНО** (в приложении нет WARP-движка; это
      отдельный крупный блок; фиксируем как открытый вопрос).

## Журнал (последние события)
- 2026-12-22: Согласована схема (фронт-пул + final_best с метками + логика
  приложения). Создан PLAN.md. Начата переделка чекера.
- 2026-12-22: Реализованы `front_pool.txt` (≤20 стелс-реле, не блокированные из РФ)
  и `final_best.txt` (топ 150: direct-by-quality первыми, chain-only в конце;
  SS/DPI-протоколы всегда chain). `_collect_chain_fronts` предпочитает front_pool.
  Интегрировано в main(). Локальные синтетические тесты + py_compile OK. Запушено
  `713b41a38`. Запущен прогон для энд-ту-энд проверки (id — в след. записи).
- [x] 2026-12-22 Этап 1 (чекер) подтверждён: прогон 50942576219 success,
  `front_pool.txt`=20, `final_best.txt`=150, best-first.
- 2026-12-22 Этап 2 (приложение GoldVPN1_6) ИМПЛЕМЕНТИРОВАН, `assembleDebug` — OK
  (device offline, только сборка; smoke-тест на эмуляторе/девайсе НЕ проводился):
  * Models.kt — `ServerInfo.chainOnly`, `ParsedSubscription.frontCount/bypassApplied`,
    `VpnUiState.bypassEnabled/frontCount`; тумблер в state переживает connect/ping
    (все прочие апдейты через `.copy()`).
  * AppPrefs.kt — `bypassEnabled`, `rawFrontSubscription` (кэш front_pool.txt).
  * SubscriptionParser — `parseBypass(targetRaw, frontRaw, bypass)`: фронты
    `front-0..N` (валидируются, битые пропускаются), balancer `front-lowest`
    (lowest-delay) в псевдо-селектор + selector `proxy`; при bypass=true каждый
    таргет получает `detour:"front-lowest"`; `isChainOnly` повторяет правило
    чекера (_CHAIN_TRANSPORTS: ss/kcp/ws/grpc/http/h2/tcp БЕЗ TLS ⇒ chain;
    *+tls/reality/trojan/hy2/tuic ⇒ direct). Пустой пул ⇒ `effectiveBypass=false`
    ⇒ chain-серверы исключаются (прямой режим, не мёртвые SS в списке).
  * SubscriptionRepository — `refresh()` качает цели + `front_pool.txt`
    (URL выводится из sourceUrl подменой имени файла; override `goldvpn.frontUrl`
    → BuildConfig.FRONT_URL_OVERRIDE); `buildFromCache(context, bypass)` — пересборка
    без сети при переключении тумблера; `loadCached` учитывает тумблер.
  * VpnController — init/applySubscription пишут `bypassEnabled/frontCount` в state;
    переключение при подключенном VPN ⇒ рестарт ядра с новым конфигом.
  * MainActivity — карточка-тумблер «Обход блокировок» (SwitchCompat) под
    Split tunneling; toggle → `buildFromCache` + `applySubscription(resetManual=true)`;
    подпись: выкл/вкл/пул пуст («прямой режим»); бейдж «через обход» у chainOnly
    строк; toast после «Обновить»: «Загружено: N серверов · фронтов: M».
  * res — activity_main.xml (btnBypass/switchBypass/tvBypassSub), строки
    ru/en/RU (bypass_toggle_*, bypass_no_cache, bypass_empty_pool, main_row_via_front,
    main_loaded_summary).
  * local.properties (gitignored, dev) — sourceUrl → `final_best.txt`.
  * Проблемы/решения: org.json JSONArray нет `isEmpty()` → `length()>0`;
    isChainOnly сначала брал transport.tls — исправлено на outbound.tls
    (vless/vmess кладут TLS-обёртку туда), правило сверено с cl.py.
- Открытые вопросы этапа 2 (для пользователя):
  1. **Firebase RTDB `servers/source_url`** в проде всё ещё указывает на старую
     подписку? В dev-оверрайде теперь `final_best.txt`. Решить, куда указать
     прод (final_best.txt будет достаточно для двух файлов: фронт выводится
     автоматически). Нужен доступ к Firebase/очередная правка.
  2. **WARP/AmneziaWG fallback при мёртвом пуле фронтов — отложен** (нет WARP-движка
     в приложении; отдельный крупный блок). Сейчас мёртвый пул ⇒ «прямой режим».
  3. Smoke-тест на устройстве/эмуляторе не проведён (нет подключённых девайсов);
     проверить: тумблер → рестарт ядра, detour-цепочка реально качает через фронт.
  4. Бейдж «через обход» — по протоколу; точную метку каждого сервера из чекера
     приложение не получает (нет копии meta в final_best.txt). Это ок, т.к. правило
     songbox повторяет cl.py (_CHAIN_TRANSPORTS).
- 2026-12-22 Проверка на origin/main после авто-прогонов: front_pool.txt = 20 строк
  конфигов, final_best.txt = 150 (лимиты соблюдены, без дублей/пустых строк).
  Первые 2 строки каждого файла — служебные header'ы `//profile-title`,
  `//profile-update-interval` (приходят из исходных подписок); парсер приложения
  их пропускает (строки, начинающиеся с `//`). Дублирующих пустых строк нет.
- 2026-12-22 ПРОБЛЕМА (пользователь): в Hiddify загруженные front_pool + final_best
  показывают ВСЕ серверы мёртвыми (front 16/16, best 134/134), хотя в final.txt
  часть серверов работает.
  ДИАГНОЗ (по results.json от 2026-12-22): `ru_ok=None` у 1045/1189 серверов
  (RU-проверка через check-host не успевает в бюджет RU_CHECK_TIME_BUDGET=300s —
  за это время обрабатывается лишь ~150 хостов, остальные остаются «не проверены»).
  Политика сборки файлов была fail-open: `None` трактовался как «оставить», поэтому
  в front/best попадали серверы БЕЗ RU-валидации (в best даже 2 с ru_ok=False).
  Дополнительно: даже ru_ok=True — это только TCP-connect из RU-датацентров
  check-host (Moscow/SPb), а не реальный туннель с RU-сети.
  ФИКС (cl.py):
  * `build_ru_validated_files`/_front_ok — публикуем ТОЛЬКО `ru_ok is True`
    (доказанно достижимые из РФ). None/False никогда не попадают в RU-валидированные
    файлы (fail-closed для этих файлов).
  * новый `_ru_check_publish_candidates(configs, RESULTS)` перед build: RU-проверяет
    ОГРАНИЧЕННЫЙ пул кандидатов (fronts top~60 + best top~450, в порядке приоритета),
    со свежим бюджетом (TARGETED_RU_BUDGET=1500s) и ретраем на 429; не проверенные
    за бюджет просто не публикуются. Т.к. streaming-воркер с дедлайном 300s физически
    не может покрыть >1000 хостов.
  * Проверено синтетикой (только True в выводе; direct перед chain; tro(ru_ok None)
    и hy2(ru_ok False) исключены) + живым check-host (1.0.0.1:443 → True записан
    в RESULTS, cc DE через ip-api).
  Остаётся: check-host RU — это датацентровые ноды, а не residential-ISP пользователя;
  возможны остаточные расхождения (сервер, TCP-reachable от датацентра, но не
  работающий у пользователя). Плюс сам «alive»-тест живёт на US/EU CI-раннере —
  сервер должен дорабатывать и из RU-датацентра, и из US/EU. WARP/AmneziaWG
  fallback по-прежнему отложен.
- 2026-12-22 ПРОБЛЕМА на прогоне: `without-timer` упал с `UnboundLocalError:
  cannot access local variable '_ru_check_rate_limited'` — в
  `_ru_check_publish_candidates` присваивалась переменная без `global` → Python
  считает её локальной. ФИКС: `global _ru_time_deadline, _ru_check_rate_limited`
  (+ сброс флага в начале прохода). Запушено `b0bc2a29f`. Прогон перезапущен
  автоматически (push → without-timer).
- 2026-12-22 Прогон 50962296437 (without-timer, коммит `b0bc2a29f`) завершился
  успешно за 30м12с. Скрипт отработал через точечный RU-проход:
  `RU targeted: done (135 hosts, 109 reachable)` → собрал `front_pool.txt: 20
  stealth RU-reachable fronts`, `final_best.txt: 109 targets (direct 109 + chain-only)`
  — т.е. НОВАЯ логика работает: в файлы попадают только `ru_ok True`-серверы.
  ВАЖНО: **эти файлы НЕ были закоммичены** — воркфлоу `just-for-collector.yml`
  коммитил только `$FILE1="final.txt"` (`git add $FILE1`), поэтому новые
  front_pool/final_best выброшены, а в репозитории так и остались файлы от
  `f2350bdbe` (01:59, ДО фикса, старая fail-open логика). Пользователь проверил в
  Hiddify именно эти СТАРЫЕ файлы → front 16/16 и best 134/134 «мёртвые» — это НЕ
  оценка фикса.
  ФИКС (workflow): `just-for-collector.yml` теперь коммитит
  `FILES="final.txt final_all.txt front_pool.txt final_best.txt results.json"`
  (как cl.yml, который делает `git add -A`).
  ОТКРЫТЫЙ ВОПРОС: проверять ли пользователю обновлённые файлы после следующего
  прогона — и если снова «все мёртвые», то check-host TCP из RU-датацентров не
  коррелирует с residential-ISP пользователя (ru_ok=True в основном у Cloudflare-
  hosted vless — TCP-connect к CDN всегда успешен, но это не значит, что конфиг
  туннелирует с сети пользователя). Тогда авторитетный путь — ЛОКАЛЬНЫЙ RU-прогон
  с выключенным VPN (`is_host_port_accessible_from_ru` при `_local_network_is_ru()`
  помечает как `ru_ok=True` всё, что прошло туннель-тест С ЭТОЙ сети = Hiddify-эквивалент).

- 2026-12-23 ЛОКАЛЬНОЕ РАССЛЕДОВАНИЕ (RU-сеть, Beeline Москва, VPN выкл):
  * Скан всех 1099 конфигов опубликованного `final.txt` через `process_ping`:
    cold-пинг прошли 7, полный тест (пинг+скорость >=50 КБ/с) прошёл **1** —
    `vless REALITY us.videotools.media:443` (223 мс warm, 545 КБ/с).
    Остальные 6 (vmess CF, ss 178.93.x) падали на warm-пинге/скорости.
    `ru_ok True` из check-host (31 Cloudflare ws+tls) — все мертвы, подтверждено.
  * Через этот REALITY-сервер как фронт проверил `_chain_probe` 5 SS-конфигов
    из `final.txt` — **все 5 живые** (265–337 мс, 430–760 КБ/с). Схема
    «фронт из front_pool + SS через detour» работает, если фронт реальный.
  * Проблемы в `cl.py`:
    1) `chain_pass()` писал только `final_chain.txt`; цепочка не попадала
       в `RESULTS`/`final_best.txt` (а именно SS-таргеты нужны приложению в
       режиме «Обход блокировок»).
    2) `chain_pass()` брал фронты из старого `front_pool.txt` (мёртвые
       Cloudflare) вместо свежих direct-alive серверов этого прогона.
    3) CI (US/EU) перезаписывал `front_pool.txt`/`final_best.txt` по check-host
       TCP (ложные True на Cloudflare), затирая RU-результаты.
  * ФИКСЫ в `cl.py`:
    - `build_ru_validated_files(configs, results, chain_results=None)`: в
      `final_best` после direct-серверов добавляются chain-only таргеты
      (`config_transport in _CHAIN_TRANSPORTS`), прошедшие `chain_pass` через
      живой фронт (с warm ping/speed из chain-результата); direct — только
      `ru_ok True`.
    - `chain_pass()` возвращает `{config: res}`; фронты — сначала текущие
      direct-alive stealth (`_FRONT_TRANSPORTS`, ru_ok True), затем
      `chain_test.front_configs`; файлы на диске только если нет свежих.
      В результатах только таргеты со скоростью >= `SPEED_MIN_KBPS`.
    - `main()`: `_ru_check_publish_candidates` + `build_ru_validated_files`
      выполняются ТОЛЬКО при `_local_network_is_ru()`; на не-RU (CI) файлы
      `front_pool.txt`/`final_best.txt` не перезаписываются (остаются версии
      последнего локального RU-прогона). check-host-проход в CI больше не
      тратит 25 минут.
  * ЗАПУЩЕН полный локальный прогон `cl.py` (свежий fetch подписок → 1288
    уникальных конфигов, `INCREMENTAL_PUBLISH=0`, VPN выкл) для получения
    авторитетных `front_pool.txt`/`final_best.txt`/`final_chain.txt`.
  * ДОП. ФИКС по ходу локального прогона: на RU-сети `_ru_worker_start()` и
    `_ru_check_publish_candidates()` ставят `_ru_time_deadline = 0` (бюджет 300s
    не нужен: локальный вердикт мгновенный; иначе direct-alive сервера,
    найденные после 5-й минуты ping_all, оставались с ru_ok=None);
    `chain_pass()` для `cur_fronts` больше не требует ru_ok=True — берёт все
    direct-alive stealth из FIN_CONF этого прогона (они уже доказаны туннель-
    тестом). В текущем (уже запущенном) прогоне оба фронта успели получить
    ru_ok=True: 132.243.212.54:443 (CY) и 147.90.236.170:8443 (CH); FIN_CONF=2.

--------------------------------------------------------------------------------
- 2026-12-23 ПРОГОН №2 (20:00–20:22, RU Beeline, VPN выкл, INCREMENTAL_PUBLISH=0)
  Результаты:
  * FIN_CONF (direct из RU): 4 = vless reality 132.243.212.54:443,
    31.77.219.0:8443, 74.117.196.16:443 (eef-зеркало us.videotools.media)
    + ss 178.93.212.153:19999 (прошёл direct); `results.json` count=4, ru_ok=True.
  * front_pool.txt = 3 живых стелс-фронта (132/31/74), final_best.txt = 7
    таргетов (3 direct + 4 chain-only), final_chain.txt = 3.
  * Chain-pass нашёл ТОЛЬКО 3 успеха из 542 таргетов — ошибка методики:
    скорость мерилась при 40 параллельных sing-box (общий аплинк фронта +
    CPU) → почти все таргеты набирали <50 КБ/с и фильтровались
    SPEED_MIN_KBPS. Проверено отдельно: gate проходит 40/40 и 24/24, но при
    40-кратной конкурентности скорости 4–41 КБ/с; последовательно 91–288 КБ/с.
  * ФИКС в `cl.py`: chain-pass в 2 этапа —
    1) gate-проба всеми фронтами при полном конкурентности (быстрый Apple
       probe, скорость не мешается): какие таргеты живы через какой фронт;
    2) verify-проба прошедших gate через тот же фронт при CHAIN_VERIFY_WORKERS=8
       (справедливая скорость, порог CHAIN_SPEED_MIN_KBPS=30 вместо 50 —
       полоса фронта делится между verify-сессиями). `chain_results` по-прежнему
       {config: res} с front/front_index.
  * Фронты флапают пакетно (132/31 то OK то timeout; 74 живёт стабильнее);
    без повторных проб в main pass хорошие фронты теряются. Фронт-резерв
    (front_rescue_pass, 16 воркеров, прежние публикованные фронты + все
    failed stealth при <4 фронтах) в прогоне №2 поймал 132 и 74 — оставляем.
  * REBUILD файлов (focused, 20:2x): standalone `rebuild_ru_validated.py`
    восстановил FIN_CONF+RESULTS из results.json, прогнал НОВЫЙ 2-ступенчатый
    chain-pass по всем 542 chain-only таргетам через живые фронты и пересобрал
    front_pool/final_best/final_chain. Тем самым опубликованный список
    перепроверен на момент публикации (а не 40-минутной давности).
- TODO после публикации: пользователь обновляет подписку в приложении/Hiddify,
  проверяет direct (4 сервера из RU) и bypass «Обход блокировок»
  (SS/ws таргеты через front_pool).
  Результат REBUILD: 496 chain-only (ss 487, tcp 5, ws 4) через живые фронты
  (скорости 36–831 КБ/с при 8 воркерах), final_best = 150 (3 direct + 147 ss),
  front_pool = 3. Независимая перепроверка перед публикацией: direct probe 3/3
  фронтов OK, chain verify 6/6 случайных ss-таргетов OK (134–612 КБ/с через 132).
