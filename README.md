# POP3 Honeypot

Honeypot emulujący protokół POP3 (Post Office Protocol 3) z automatyczną klasyfikacją ataków.

## Opis projektu

Ten honeypot emuluje serwer POP3 działający na porcie 110. Rejestruje wszystkie interakcje z atakującymi, zapisuje je do bazy danych SQLite oraz automatycznie klasyfikuje wykryte zdarzenia do pięciu kategorii ataków przy użyciu heurystycznych reguł.

### Funkcjonalności

- **Emulacja protokołu POP3**: Obsługa podstawowych komend (USER, PASS, STAT, LIST, RETR, DELE, QUIT, NOOP, RSET, UIDL, TOP)
- **Logowanie do SQLite**: Wszystkie zdarzenia zapisywane z timestampem, IP źródłowym, payloadem i klasyfikacją
- **Automatyczna klasyfikacja ataków**: 5 kategorii + unknown
- **Uruchomienie w Docker**: Łatwe wdrożenie przez `docker-compose up`
- **Monitoring w czasie rzeczywistym**: Opcjonalny logviewer do podglądu zdarzeń

## Architektura

```
honeypot_pop3/
├── honeypot/                   # Kod źródłowy honeypota
│   ├── Dockerfile              # Obraz Docker
│   ├── pop3_server.py          # Główny serwer POP3 (570 linii)
│   ├── classifier.py           # Moduł klasyfikacji ataków (308 linii)
│   ├── database.py             # Obsługa bazy SQLite (251 linii)
│   └── requirements.txt        # Zależności (puste - stdlib tylko)
│
├── data/                       # Dane honeypota (montowane z hosta)
│   ├── .gitkeep                # Utrzymuje katalog w git
│   └── honeypot.db             # Baza SQLite (ignorowana przez git)
│
├── scripts/                    # Narzędzia pomocnicze
│   ├── attack.py               # Symulator ataków (wszystkie typy)
│   └── monitor.py              # Monitor w czasie rzeczywistym
│
├── docs/                       # Dokumentacja projektu
│   ├── SPRAWOZDANIE.md         # Sprawozdanie (4 strony)
│   ├── ZGODNOSC_Z_WYMAGANIAMI.md  # Weryfikacja zgodności
│   ├── CLAUDE.md               # Instrukcje dla Claude Code
│   └── projekt.md              # Treść zadania projektowego
│
├── docker-compose.yml          # Konfiguracja Docker Compose
├── schema.sql                  # Schemat bazy danych (referencyjny)
├── .gitignore                  # Ignorowane pliki
└── README.md                   # Ten plik
```

### Moduły

1. **pop3_server.py**: Główny serwer asynchroniczny obsługujący protokół POP3
2. **classifier.py**: Implementacja heurystyk klasyfikacji ataków
3. **database.py**: Zarządzanie bazą SQLite, logowanie i agregacja danych

## Kategorie ataków

### 1. `brute_force` (Atak słownikowy)
- **Heurystyka**: ≥10 nieudanych prób logowania z tego samego IP w ciągu 60 sekund
- **Confidence**: 0.9-0.95 (wyższe dla wielu różnych nazw użytkowników)

### 2. `command_injection` (Wstrzyknięcie komend)
- **Heurystyka**: Wzorce komend systemowych w polach USER/PASS
- **Wzorce**: `; ls`, `&& cat`, `| nc`, backticks, `/bin/bash`, itp.
- **Confidence**: 0.70-0.95

### 3. `buffer_overflow` (Przepełnienie bufora)
- **Heurystyka**: Bardzo długie wartości (>1024 znaki) lub powtarzające się wzorce
- **Wzorce**: `AAAA...`, `%s%s%s`, `%x%x%x`, NOP sled
- **Confidence**: 0.80-0.85

### 4. `scanning` (Skanowanie/enumeracja)
- **Heurystyka**: ≥20 zdarzeń z jednego IP w ciągu 60 sekund LUB ≥15 połączeń
- **Confidence**: 0.80-0.90

### 5. `protocol_abuse` (Nadużycie protokołu)
- **Heurystyka**: Komendy w złej kolejności, nieznane komendy, znaki non-ASCII
- **Przykłady**: RETR bez uwierzytelnienia, nieznane komendy POP3
- **Confidence**: 0.75-0.90

### `unknown` (Nieznane/benign)
- Zdarzenia, które nie spełniają żadnej z powyższych reguł
- **Confidence**: 0.0-0.1

## Wymagania

- Docker
- Docker Compose
- (Opcjonalnie) Dostęp do maszyny z otwartym portem 110

## Instalacja i uruchomienie

### 1. Uruchomienie honeypota

```bash
# Sklonuj lub skopiuj projekt
cd honeypot_pop3

# Uruchom honeypot
docker-compose up -d

# Zobacz logi
docker-compose logs -f honeypot
```

### 2. Uruchomienie z logviewerem (monitoring)

```bash
# Uruchom z profilem monitoringu
docker-compose --profile monitoring up -d

# Zobacz logi z logviewera
docker-compose logs -f logviewer
```

### 3. Zatrzymanie

```bash
docker-compose down
```

### 4. Zatrzymanie z usunięciem danych

```bash
docker-compose down -v
```

## Dostęp do bazy danych

Baza danych SQLite znajduje się w lokalnym katalogu `data/honeypot.db`.

### Bezpośredni dostęp

```bash
# Otwórz w sqlite3
sqlite3 data/honeypot.db

# Lub użyj Pythona
python3 -c "import sqlite3; conn = sqlite3.connect('data/honeypot.db'); print(conn.execute('SELECT COUNT(*) FROM logs').fetchone())"
```

### Monitoring w czasie rzeczywistym

```bash
# Monitor ze statystykami (odświeżanie co 5s)
python3 scripts/monitor.py

# Śledzenie na żywo (tail -f style)
python3 scripts/monitor.py --follow

# Jednorazowe wyświetlenie statystyk
python3 scripts/monitor.py --stats

# Własny interwał odświeżania
python3 scripts/monitor.py --interval 10
```

## Przykładowe zapytania SQL

```sql
-- Wszystkie ataki brute force
SELECT timestamp, src_ip, parsed, confidence, details
FROM logs
WHERE classification = 'brute_force'
ORDER BY timestamp DESC;

-- Ataki z konkretnego IP
SELECT timestamp, event_type, classification, parsed
FROM logs
WHERE src_ip = '192.168.1.100'
ORDER BY timestamp ASC;

-- Statystyki dzienne
SELECT * FROM daily_summary ORDER BY day DESC;

-- Rozkład ataków
SELECT classification, COUNT(*) as count
FROM logs
GROUP BY classification
ORDER BY count DESC;

-- Top 10 atakujących IP
SELECT src_ip,
       COUNT(*) as event_count,
       COUNT(DISTINCT classification) as attack_types,
       GROUP_CONCAT(DISTINCT classification) as classifications
FROM logs
WHERE classification != 'unknown'
GROUP BY src_ip
ORDER BY event_count DESC
LIMIT 10;

-- Próby uwierzytelnienia
SELECT timestamp, src_ip, parsed, details
FROM logs
WHERE event_type = 'auth_attempt'
ORDER BY timestamp DESC
LIMIT 20;
```

## Testowanie honeypota

### Podstawowe testy z telnet

```bash
# Połącz się z honepotem
telnet <IP_HONEYPOTA> 110

# Przykładowa sesja:
USER testuser
PASS testpass
STAT
LIST
RETR 1
QUIT
```

### Testy ataków z attack.py

Najłatwiej użyć dostarczonego skryptu:

```bash
# Wszystkie ataki na raz
python3 scripts/attack.py localhost 110 --all

# W dwóch terminalach równocześnie:
# Terminal 1:
python3 scripts/monitor.py --follow

# Terminal 2:
python3 scripts/attack.py localhost 110 --all
```

### Manualne testy (opcjonalnie)

#### Brute Force (hydra)

```bash
hydra -L users.txt -P passwords.txt <IP_HONEYPOTA> pop3
```

#### Scanning (nmap)

```bash
nmap -p 110 -sV <IP_HONEYPOTA>
nmap -p 110 --script pop3-capabilities <IP_HONEYPOTA>
```

### Skrypt automatycznego testowania (attack.py)

```bash
# Wszystkie typy ataków
python3 scripts/attack.py localhost 110 --all

# Pojedyncze ataki
python3 scripts/attack.py localhost 110 --attack brute_force
python3 scripts/attack.py localhost 110 --attack command_injection
python3 scripts/attack.py localhost 110 --attack buffer_overflow
python3 scripts/attack.py localhost 110 --attack scanning
python3 scripts/attack.py localhost 110 --attack protocol_abuse
python3 scripts/attack.py localhost 110 --attack normal

# Własna liczba prób
python3 scripts/attack.py localhost 110 --attack brute_force --count 50
python3 scripts/attack.py localhost 110 --attack scanning --count 100
```

Lub użyj oryginalnego skryptu bash:

```bash
python3 scripts/attack.py localhost 110 --all
```

## Struktura bazy danych

### Tabela `logs`

| Kolumna | Typ | Opis |
|---------|-----|------|
| id | INTEGER | Klucz główny |
| timestamp | TEXT | ISO 8601 timestamp |
| day | TEXT | Data (YYYY-MM-DD) |
| src_ip | TEXT | IP źródłowe |
| src_port | INTEGER | Port źródłowy |
| dst_port | INTEGER | Port docelowy (110) |
| protocol | TEXT | Protokół (pop3) |
| event_type | TEXT | Typ zdarzenia |
| raw | TEXT | Surowe dane (może być base64) |
| parsed | TEXT | Sparsowane dane |
| classification | TEXT | Klasyfikacja ataku |
| confidence | REAL | Pewność klasyfikacji (0.0-1.0) |
| details | TEXT | JSON z dodatkowymi informacjami |
| headers | TEXT | JSON z nagłówkami |

### Tabela `daily_summary`

| Kolumna | Typ | Opis |
|---------|-----|------|
| day | TEXT | Data (PRIMARY KEY) |
| total_events | INTEGER | Liczba zdarzeń |
| by_class | TEXT | JSON z rozkładem klasyfikacji |
| first_seen | TEXT | Pierwszy timestamp |
| last_seen | TEXT | Ostatni timestamp |

## Wdrożenie na maszynie uczelnianej

### 1. Logowanie do maszyny

```bash
# SSH do maszyny uczelnianej
ssh bin-<login>@bin-<login>.vm.wmi.amu.edu.pl

# Hasło root: bin2025
su -
```

### 2. Instalacja Docker (jeśli nie zainstalowany)

```bash
# Aktualizacja systemu
apt-get update
apt-get install -y docker.io docker-compose

# Start Docker
systemctl start docker
systemctl enable docker
```

### 3. Wdrożenie honeypota

```bash
# Sklonuj repozytorium
cd ~
git clone https://git.wmi.amu.edu.pl/s504293/honeypot_pop3.git
cd honeypot_pop3

# Stwórz katalog na dane
mkdir -p data

# Zbuduj i uruchom
docker-compose up -d

# Sprawdź status
docker-compose ps
docker-compose logs -f

# Test działania
telnet localhost 110
```

### 4. Konfiguracja firewall (opcjonalnie)

```bash
# Otwórz port 110 (jeśli potrzeba)
ufw allow 110/tcp
```

## Rozwiązywanie problemów

### Problem: Brak uprawnień do portu 110

Porty poniżej 1024 wymagają uprawnień root. Rozwiązania:

1. Uruchom Docker jako root
2. Zmień port w `docker-compose.yml` na `"1110:110"` i testuj na porcie 1110

### Problem: Kontener się restartuje

```bash
# Sprawdź logi
docker-compose logs honeypot

# Sprawdź health check
docker inspect pop3_honeypot | grep -A 10 Health
```

### Problem: Baza danych nie zapisuje

```bash
# Sprawdź czy katalog data/ istnieje
ls -la data/

# Sprawdź uprawnienia
ls -l data/honeypot.db

# Sprawdź logi błędów
docker-compose logs honeypot | grep -i "error\|exception"

# Zrestartuj kontener
docker-compose restart honeypot
```

### Problem: Monitor nie działa

```bash
# Sprawdź czy baza istnieje
ls -l data/honeypot.db

# Uruchom z debugowaniem
python3 scripts/monitor.py --stats

# Sprawdź połączenie z bazą
python3 -c "import sqlite3; conn = sqlite3.connect('data/honeypot.db'); print('OK')"
```


## Narzędzia pomocnicze

### monitor.py - Monitoring w czasie rzeczywistym

```bash
# Statystyki z auto-refreshem (co 5s)
python3 scripts/monitor.py

# Śledzenie na żywo (tail -f)
python3 scripts/monitor.py --follow

# Jednorazowe statystyki
python3 scripts/monitor.py --stats

# Własny interwał
python3 scripts/monitor.py --interval 10
```

Wyświetla:
- Łączną liczbę zdarzeń
- Rozkład klasyfikacji (z wykresem)
- Top 10 atakujących IP (24h)
- Ostatnie 10 ataków
- Statystyki z ostatniej godziny

### attack.py - Symulator ataków

```bash
# Wszystkie typy ataków
python3 scripts/attack.py localhost 110 --all

# Pojedyncze ataki
python3 scripts/attack.py localhost 110 --attack brute_force
python3 scripts/attack.py localhost 110 --attack command_injection
python3 scripts/attack.py localhost 110 --attack buffer_overflow
python3 scripts/attack.py localhost 110 --attack scanning
python3 scripts/attack.py localhost 110 --attack protocol_abuse
python3 scripts/attack.py localhost 110 --attack normal

# Parametry
python3 scripts/attack.py localhost 110 --attack brute_force --count 50
python3 scripts/attack.py localhost 110 --attack scanning --count 100
```

## Autor

- **Mikołaj Karwacki** - UAM WMI
- **Protokół**: POP3
- **Repozytorium**: https://git.wmi.amu.edu.pl/s504293/honeypot_pop3


