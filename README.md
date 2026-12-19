# SOMONIX VPN

Telegram Mini App и автоматически обновляемый список бесплатных серверов **VLESS Reality** (транспорты TCP / raw / gRPC).

## Что внутри

| Файл | Назначение |
| --- | --- |
| `index.html` | Тёмный золотой интерфейс Telegram Mini App. Выбор устройства **Android** (Happ / INCY) или **Windows** (Happ), установка приложения и кнопка «Пайваст кардани серверҳо» с deep-link, внизу — кнопка копирования ссылки на `sub.txt`. |
| `scraper.py` | Собирает открытые VLESS-конфиги из публичных GitHub-источников (barry-far, SoliSpirit, 0xRadikal, Leon406, VestraNet, wa3duck и др.), оставляет **только** `vless://` с `security=reality` и непустым `pbk=` (все `security=tls`, `type=ws`, `type=xhttp`, `httpupgrade` и конфиги без Reality отбрасываются), убирает российские IP (RU CIDR + GeoIP) и домены `.ru`, отбрасывает фейковые конфиги, указывающие на крупные сайты или CDN-адреса Cloudflare / Akamai / Fastly, несколько раз проверяет TCP-соединение, выбирает 25 самых быстрых и стабильных серверов, определяет реальную страну IP через `ip-api.com/batch` и переименовывает их в `🇩🇪 Германия 1`, `🇳🇱 Нидерланды 1` и т.д. |
| `.github/workflows/update_vpn.yml` | GitHub Action: запуск каждые 2 часа (`0 */2 * * *`) и вручную, коммит `sub.txt` от `github-actions[bot]`. |
| `sub.txt` | Готовый список серверов с `#profile-title: SOMONIX VPN` для Happ / INCY / других клиентов. |
| `ru_cidr.txt` | Кэш российских IPv4-диапазонов. |

## Ссылки

- **Mini App:** `https://man2010m21-hash.github.io/somonix-family-vpn/`
- **Список серверов:** `https://man2010m21-hash.github.io/somonix-family-vpn/sub.txt`
- **Репозиторий:** `https://github.com/man2010m21-hash/somonix-family-vpn`

## Локальный запуск

```bash
python scraper.py
```

Скрипт использует только стандартную библиотеку Python 3.9+ (зависимостей нет).
Для определения стран используется бесплатный `ip-api.com/batch` (резерв — `ipwho.is`).

## Важно

Публичные бесплатные серверы не гарантируют конфиденциальность и стабильность. Для чувствительных данных используйте собственный VPS.
