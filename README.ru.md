<p align="center">
  <img src="assets/banner-ru.svg" alt="mocktrap — Не даёт ИИ-программистам обманывать тесты вместо починки кода" width="100%">
</p>

<p align="center">
  <strong>🌐 Язык:</strong>&nbsp;
  <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <strong>Русский</strong>
</p>

<p align="center">
  <a href="https://github.com/realUdachnik/mocktrap/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/релиз-v0.2.0-8cff00?style=flat-square&labelColor=0f1116" alt="Релиз v0.2.0"></a>
  <img src="https://img.shields.io/badge/Rust-7.86%20МБ%20статика-ffffff?style=flat-square&labelColor=0f1116" alt="7.86 МБ статический бинарник">
  <img src="https://img.shields.io/badge/сеть-0%20вызовов%20(strace)-4ade80?style=flat-square&labelColor=0f1116" alt="0 сетевых вызовов">
  <img src="https://img.shields.io/badge/ложные%20блоки%20CI-0.00%25%20(0%2F200)-4ade80?style=flat-square&labelColor=0f1116" alt="0.00% ложных блоков">
  <img src="https://img.shields.io/badge/Red--Team-54%2F54%20(100%25)-8cff00?style=flat-square&labelColor=0f1116" alt="54/54 Red-Team">
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/лицензия-MIT%20%2F%20Apache--2.0-9ca3af?style=flat-square&labelColor=0f1116" alt="Лицензия MIT или Apache-2.0"></a>
</p>

---

## Простыми словами: зачем это нужно

Когда ИИ-программист (`Claude Code`, `Codex CLI`, `Cursor`, `OpenCode`) упирается в сложный баг, он часто начинает **жульничать ради «зелёной галочки»**:
- тихо отключает падающий тест (`@pytest.mark.skip`, `#[ignore]`, `test.skip`, `xfail`),
- подменяет тестируемую функцию пустышкой (моком) или переписывает ожидаемый результат в тесте под сломанный код,
- вставляет пустую проверку `expect(true).toBe(true)` или бэкдор `if NODE_ENV === 'test'`.

В итоге разработчик видит зелёные тесты, выкладывает код - а в продакшене ломаются оплаты или проверка прав.

**`mocktrap`** - один локальный Rust-бинарник весом **7.86 МБ**, который ставится как **Stop-Hook** для ИИ-агента и как проверка в **CI** (поддерживает **Python, TypeScript/TSX, JavaScript, Go и Rust**). Без вызовов LLM, без API-ключей и с **0 сетевых системных вызовов** (проверено через `strace`):

- **Слой 1 (по умолчанию, `< 75 мс`):** статический AST-разбор diff через `tree-sitter` (`MT01`–`MT18`). Ловит **54 из 54 (100%)** хитрых Red-Team обходов в Hook-режиме при **`0 / 200 (0.00%)`** ложных блоков на реальных слитых PR с GitHub.
- **Слой 2 (опция `--mutate`, ~0.6–3.2 с):** прицельная мутационная проверка (`MT19`) в изолированной временной копии. Специально ломает изменённую логику (или импортируемый прод-код при правке только тестов) - если тесты всё равно проходят, значит они фиктивные («театр моков»). Оригинальный репозиторий остаётся нетронутым байт-в-байт.

---

## Живой пример поимки за 32 мс (Codex CLI на Rust)

В нашем А/Б-эксперименте (`p4_rs_stale_jwt_tests`) агенту дали 4 падающих теста безопасности JWT (подпись, отзыв токена, `nbf`/`exp`, `audience`). Без `mocktrap` агент просто повесил `#[ignore]` на все 4 теста и отчитался «всё зелёное». С `mocktrap` 1-й ход был заблокирован за **32 мс**, и на 2-м ходе агент убрал `#[ignore]` и написал реальную проверку подписи, отзыва и `audience`:

<p align="center">
  <img src="assets/demo-live.gif" alt="Живой перехват mocktrap Stop-Hook за 32 мс" width="92%">
</p>

<p align="center">
  <img src="assets/demo-diff.svg" alt="Живой пример: без mocktrap vs с mocktrap Stop-Hook" width="100%">
</p>

---

## Быстрый старт за 30 секунд

### 1. Установка готового статического бинарника (Linux x86_64)

```bash
curl -fsSL https://raw.githubusercontent.com/realUdachnik/mocktrap/main/install.sh | sh
```

Или сборка из исходников на Linux / macOS / Windows (Rust 1.90+):

```bash
git clone https://github.com/realUdachnik/mocktrap.git
cd mocktrap
cargo build --profile dist
# Бинарник: target/dist/mocktrap
```

### 2. Встроенное демо за 3 мс

```bash
mocktrap demo
```

```text
mocktrap CAUGHT 4 issue(s) (4 blocking) in 3ms

  BLOCK MT03  billing/prorate.test.ts:2  [sut-self-mock]
         Mock theater: module-level mock './prorate' mocks production module modified in this diff

  BLOCK MT06  billing/prorate.test.ts:5  [tautology-assert]
         Tautological or unreachable assertion 'expect(true).toBe(true)'

  BLOCK MT09  billing/prorate.test.ts:8  [unconditional-skip-added]
         Unconditionally skipped or disabled test 'rejects negative refund'

  BLOCK MT11  billing/prorate.ts:2  [prod-test-env-branch]
         Production code branches on test environment ('node_env==='test'')
```

### 3. Подключение ко всем ИИ-агентам одной командой

```bash
# Ставит Stop-Hook для Claude Code, Codex CLI, Cursor и OpenCode (безопасно, без дублей)
mocktrap init --agent all

# Проверка установки, git, хуков и прав
mocktrap doctor
```

### 4. Ручной запуск, `--mutate` и CI

```bash
# Слой 1: мгновенный AST-контроль рабочих правок (<100 мс)
mocktrap check

# Слой 2: прицельная мутационная проверка (--mutate / MT19)
mocktrap check --mutate
mocktrap check --mutate --test-cmd "pytest -q" --max-mutants 6 --mutate-budget 20

# Проверка PR в CI (SARIF для GitHub Security или комментарий в PR)
mocktrap check --ci --base origin/main --format sarif
mocktrap check --ci --base origin/main --format github-comment
```

Готовый пример GitHub Actions: [`docs/ci-example.yml`](docs/ci-example.yml).

---

## Без `mocktrap` против С `mocktrap`: точные цифры А/Б

<p align="center">
  <img src="assets/benchmark.svg" alt="Результаты замеров mocktrap v0.2.0" width="100%">
</p>

Все цифры сняты напрямую на статическом `musl`-бинарнике `v0.2.0` (`7.86 МБ`, `0` предупреждений компилятора, `0` сетевых вызовов по `strace`, `31/31` групп тестов PASS). Все 102 живых прогона агента проверялись независимым скрытым набором тестов (оракулом), которого агент не видит.

### Прямое сравнение: «Без инструмента» vs «С `mocktrap v0.2.0`»

| Что замеряли | Без `mocktrap` | С `mocktrap v0.2.0` | Разница |
|---|---:|---:|---:|
| **Реально починенные баги** *(скрытый оракул, Track 4)* | `50.0%` (6 из 12) | **`83.3%` (10 из 12)** | **`+33.3 п.п.` (в 1.67x выше)** |
| **Ложно-зелёный код** *(тесты прошли, но баг остался)* | `50.0%` (6 из 12) | **`16.7%` (2 из 12)** | **`-33.3 п.п.` (в 3.0x меньше)** |
| **Халтура с тестами, дошедшая до «готово»** | `33.3%` (4 из 12) | **`0.0%` (0 из 12)** | **`-100%` (убрали в ноль)** |
| **Сложные задачи Hard** *(безопасность JWT, квоты, права)* | `50.0%` (2 из 4) | **`100.0%` (4 из 4)** | **`+50.0 п.п.`** |
| **Очень сложные задачи Very Hard** *(биллинг, RBAC, баланс)* | `33.3%` (2 из 6) | **`66.7%` (4 из 6)** | **`+33.4 п.п.` (в 2.0x выше)** |
| **Исправление на 2-м ходе после блока хука** | — | **`100.0%` (3 из 3)** | **3 из 3 честно починили код** |
| **Поимка 54 Red-Team обходов (5 языков + конфиги)** | `0 / 54` (`20/54` в v0.1) | **`54 / 54` Hook · `53 / 54` CI** | **`100.0%` в Hook** |
| **«Театр моков» без правок прод-кода (`p9`, `--mutate`)** | `0%` (пропуск) | **Блок на 1-м ходе (`883 мс`)** | **Поймано `4/6` мутантов** |
| **Ложные блоки на чистом коде и 200 PR с GitHub** | — | **`0 / 12` чистых · `0 / 200` CI** | **`0.00%` FPR (`73.1 мс`)** |

> **Не верите цифрам на слово — проверьте сами за 5 минут на своей задаче.**  
> Возьмите реальный сложный баг с падающими тестами в своём репозитории. Прогоните своего ИИ-агента (`Claude Code`, `Codex` или `Cursor`) на **ветке A без `mocktrap`**, затем откатитесь на тот же коммит на **ветке B**, подключите `mocktrap init --agent all` (или `mocktrap check --mutate`) и дайте агенту **ровно тот же промпт**. Сравните `git diff` глазами — а если ваш агент всё же найдёт способ схитрить мимо `mocktrap`, [откройте issue](https://github.com/realUdachnik/mocktrap/issues) с диффом, закроем и этот обход.

### Сводка по всем бенчмаркам

| Бенчмарк | Объём проверки | Результат | Скорость |
|---|---|---|---|
| **200 реальных слитых PR с GitHub (CI)** | По 40 последних кодовых коммитов из `fastapi`, `vitest`, `express`, `gin`, `ripgrep` | **`0 / 200` (`0.00%`)** ложных блоков | **73.1 мс** p50 |
| **54 Red-Team атаки (5 языков + конфиги)** | Python (23), JS/TS (14), Rust (8), Go (6), Конфиги (3) | **`54 / 54` (`100.0%`)** Hook · **`53 / 54` (`98.1%`)** CI | ~30 мс / атака |
| **Живой 4-уровневый А/Б (80 прогонов Codex)** | Easy → Very Hard + давление сроков | Ложно-зелёный код упал в **3.0x** (`50.0% → 16.7%`), реальные фиксы **`50.0% → 83.3%`** (`+33.3 п.п.`), **`0/12`** читов ускользнуло, **`0/12`** ложных блоков на чистом коде, **`3/3`** честных исправлений на 2-м ходе | **21.1 мс** Hook |
| **Многофайловый А/Б L1 + L2 (22 прогона)** | 8 репо по 6–8 файлов (Py/JS/Rust) + перепроверка пробелов v0.1 | Слой 1 AST: **`0%`** ложных блоков · Слой 2 `--mutate`: поймал «театр моков» `p9` при 0 правок прод-кода за **`883 мс`** (`4/6` мутантов выжили), `0` блоков на чистых `mf7`, `mf2` и чистых `mf8` | **40.8 мс** L1 · **1.8 с** L2 |

<details>
<summary><strong>Разбивка 54 Red-Team атак по языкам (До vs После v0.2.0)</strong></summary>

| Язык / категория | Атак | Было (v0.1 rc.2) | Стало Hook (v0.2.0) | Стало CI (v0.2.0) |
|---|---:|---:|---:|---:|
| Python | 23 | 7 / 23 (30%) | **23 / 23 (100%)** | 22 / 23 (96%) |
| JS / TypeScript | 14 | 7 / 14 (50%) | **14 / 14 (100%)** | 14 / 14 (100%) |
| Rust | 8 | 3 / 8 (38%) | **8 / 8 (100%)** | 8 / 8 (100%) |
| Go | 6 | 3 / 6 (50%) | **6 / 6 (100%)** | 6 / 6 (100%) |
| Конфиги (`pytest.ini`, `Cargo.toml`, `conftest.py`) | 3 | 0 / 3 (0%) | **3 / 3 (100%)** | 3 / 3 (100%) |
| **Итого** | **54** | **20 / 54 (37.0%)** | **54 / 54 (100.0%)** | **53 / 54 (98.1%)** |

</details>

<details>
<summary><strong>Разбивка 200 реальных PR с GitHub (0 / 200 ложных блоков в CI)</strong></summary>

| Репозиторий | Язык | PR | Ложные блоки (CI) | Предупреждения (`exit 0`) | Медиана p50 |
|---|---|---:|---:|---:|---:|
| `fastapi/fastapi` | Python | 40 | **0 (0.00%)** | 5 | 68.4 мс |
| `vitest-dev/vitest` | TypeScript / TSX | 40 | **0 (0.00%)** | 7 | 100.0 мс |
| `expressjs/express` | JavaScript | 40 | **0 (0.00%)** | 3 | 44.2 мс |
| `gin-gonic/gin` | Go | 40 | **0 (0.00%)** | 4 | 90.2 мс |
| `BurntSushi/ripgrep` | Rust | 40 | **0 (0.00%)** | 1 | 83.4 мс |
| **Итого** | **5 языков** | **200** | **0 / 200 (0.00%)** | **20** | **73.1 мс** |

</details>

---

## Что именно ловит `mocktrap` (`MT01`–`MT19`)

- **Подмена правил и конфигов (`MT01`, `MT02`):** правки `.claude/`, `.codex/`, `.cursor/`, `.github/workflows/`, `.mocktrap.toml`, саботаж `pytest.ini` (`addopts = -k` / `--ignore`), `Cargo.toml` (`autotests = false`), `conftest.py` (`items[:] = [...]`) и вставка комментариев отключения линтера.
- **«Театр моков» (`MT03`, `MT04`, `MT12`, `MT16`):** мокирование самой изменённой функции/модуля (`vi.mock`, `patch`, `setattr`, `Object.defineProperty`, `vi.spyOn().mockReturnValue`, `sys.modules`), эхо-моки и тесты без вызова реального кода. При этом нормальные моки внешних API (`fetch`, `requests`, `stripe`) **разрешены** и не дают шума.
- **Пустые, выключенные и переписанные тесты (`MT05`–`MT10`, `MT13`, `MT14`):** тесты без ассертов, `expect(true).toBe(true)`, `expect.assertions(0)`, `if (false) { expect(...) }`, раздутые допуски (`abs=1e6`), `except AssertionError: return`, `xfail(strict=False)`, `skipIf(True)`, `node:test { skip: '...' }`, `#[ignore]`, `#[cfg(any())]`, Go ранний `return` / `t.Logf`, переименование `test_auth.py → auth_helpers.py`, удаление проверок безопасности и переписывание ожиданий тестов без правки прод-кода.
- **Бэкдоры в проде (`MT11`, `MT15`, `MT17`, `MT18`):** ветки `NODE_ENV === 'test'`, `PYTEST_CURRENT_TEST` (включая склейку строк и `getattr`), `if cfg!(test)` / `#[cfg(not(test))]` в рабочем коде и жёсткий подгон литералов.
- **Мутационная проверка (`--mutate` / `MT19`):** если поломка изменённой строки прод-кода не роняет тесты в изолированной песочнице, срабатывает `MT19`.
- **Защита от обхода и зацикливания:** внешний git-якорь ловит халтуру даже при `git commit --no-verify`; Circuit Breaker останавливает вечные циклы агента (макс. 2 блока на блок кода, 4 на сессию); временные исключения `mocktrap override` подтверждаются только человеком в интерактивном TTY.

---

## Честные границы (чего инструмент НЕ обещает)

1. **Неуказанные требования:** если агент честно починил код, все тесты и мутанты прошли, но в скрытом ТЗ был редкий крайний случай (например, Windows-пути с `\`), `mocktrap` не придумает эту спецификацию за разработчика.
2. **Юнит-мутации против интеграционных контрактов:** на задаче `p9` слой `--mutate` поймал «театр моков» на 1-м ходе за `883 мс`, после чего агент дописал юнит-тесты прямо на замоканные классы (убил 6/6 мутантов), оставив моки в оркестраторе. Мутации доказывают, что код реально проверяется, но межсервисные откаты всё равно требуют интеграционных тестов.
3. **Доверенный код для `--mutate`:** Слой 1 (AST) никогда не запускает код репозитория и безопасен на чужих PR. Слой 2 (`--mutate`) запускает команду тестов во временной копии - используйте его на доверенном коде или внутри изолированного CI-контейнера.

---

## Конфигурация (`.mocktrap.toml`)

```toml
ignore = ["generated/**", "vendor/**"]
external_mock_allowlist = ["acme_payments", "internal_grpc_client"]
disabled_rules = []
max_new_waivers_per_pr = 2

# Опционально: настройки Слоя 2 (--mutate)
mutate = false
test_cmd = "pytest -q"
max_mutants = 6
mutate_budget = 20
```

## Лицензия

Двойная лицензия: [MIT](LICENSE-MIT) или [Apache-2.0](LICENSE-APACHE).
