# Zadanie projektowe: Implementacja i wystawienie prostego Honeypota

## Cel

Celem zadania jest zaprojektowanie, zaimplementowanie i wystawienie prostego honeypota emulującego wybrany protokół/usługę (każdy student losuje po jednym protokole). System ma rejestrować wszystkie interakcje atakujących z honeypotem, zapisywać je do bazy **SQLite** oraz automatycznie klasyfikować wykryte zdarzenia do pięciu kategorii ataków przy użyciu prostych reguł heurystycznych (wzorowanych na regułach IDS, np. Suricata).

Studenci będą atakować nawzajem swoje honeypoty (wewnątrz sieci uczelnianej), aby wygenerować ruch testowy. Celem jest zarówno poprawna emulacja usługi i rejestracja zdarzeń, jak i sensowna automatyczna klasyfikacja zdarzeń.

> **Ważne (etyka / bezpieczeństwo):** Ataki muszą być wykonywane wyłącznie w ramach infrastruktury udostępnionej przez uczelnię i między zespołami zadeklarowanymi w zadaniu. Nie wolno atakować zasobów zewnętrznych ani urządzeń/nadzorowanych systemów bez formalnej zgody.

---

## Zasady organizacyjne

* Zespoły: **4 osoby**.
* Każdy uczestnik zespołu otrzymuje (losowo) jeden protokół/usługę do emulacji (np. SSH, HTTP, FTP, MySQL, SMTP itp.).
* Honeypot musi być uruchomiony w **Dockerze** i wystawiony przez **Docker Compose** na maszynie uczelnianej (dostępnej dla studenta).
* Grupy atakują nawzajem swoje honeypoty, generując testowy ruch przy pomocy narzędzi typowych dla Kali Linux (hydra, nmap, sqlmap, nikto, dirb, curl itp.).
* Termin i sposób losowania protokołów ustalany przez prowadzącego.

---

## Wymagania funkcjonalne (co musi działać)

1. **Emulacja usługi**

   * Honeypot musi emulować zachowanie podstawowej usługi (nie musi być pełnym produkcyjnym serwerem).
   * Przykładowo: dla SSH — przyjmowanie połączeń, możliwość „logowania” (emulowane), rejestrowanie wpisywanych komend; dla HTTP — obsługa GET/POST (wszystkie możliwe końcówki, zarządzane odpowiedzi przez RAG), proste strony i endpointy do uploadu itp.
   * Emulacja musi być wystawiona na porcie odpowiadającym protokołowi.

2. **Logowanie wszystkich interakcji**

   * Każda interakcja (połączenie przychodzące, żądanie, payload, odpowiedź, wpisana komenda) musi być rejestrowana i zapisana do **SQLite**.
   * Wszystkie zapisy muszą zawierać źródłowe IP i port, timestamp, protokół, raw payload oraz (jeśli wykryte) etykietę klasyfikacji ataku i dodatkowe metadane (nagłówki też).

3. **Baza danych SQLite**

   * Jedna wspólna baza SQLite na honeypot (pliki trzymane jako wolumen Dockera).
   * Powinna istnieć tabela `logs` i tabela `daily_summary` (szczegóły poniżej — schemat).

4. **Automatyczna klasyfikacja zdarzeń**

   * System ma przypisywać każde zdarzenie do jednej z **5 klas ataku** (szczegóły dalej) + dopuszcza klasyfikację `unknown`/`benign`.
   * Reguły klasyfikacji mają być proste i deterministyczne (heurystyki), oparte o częste wzorce ataków (np. próby logowania, wzorce SQL, liczba różnych żądań).

5. **Docker / Docker Compose**

   * Całość musi działać przez `docker-compose up`.
   * Zapewniony wolumen, aby baza SQLite była trwała po restarcie.
   * Serwis powinien logować też do konsoli docker (stdout/stderr) dla wygody.

6. **Rejestracja interakcji w przypadku „interaktywnych” usług**

   * Jeśli protokół pozwala na interakcję (np. SSH — wpisywane komendy), wszystkie wpisane komendy powinny być logowane (w surowej formie i jako znormalizowany tekst).

7. **Instrukcja uruchomienia i testowania**

   * Każdy student dostarcza `README` z instrukcjami: jak uruchomić (`docker-compose up`), gdzie znajduje się DB, jak czytać logi, jak przeprowadzić testy ataków.

---

## Wymagane pliki do oddania

1. Kod honeypota (źródła) + plik `Dockerfile`.
2. `docker-compose.yml`.
3. `README.md` z instrukcjami uruchomienia i testów.
4. Plik `schema.sql` (opcjonalnie) lub opis schematu SQLite.
5. Krótkie sprawozdanie (max 4 strony) zawierające:

   * opis architektury,
   * użyte heurystyki/reguły klasyfikacji,
   * wyniki testów (co zaobserwowano),
   * przykładowe wpisy z DB (co najmniej 10 różnych zdarzeń).
6. Dostęp do uruchomionego honeypota na maszynie uczelnianej w ustalonym terminie prezentacji.

---

## Tabela SQLite — przykładowy schemat

**Tabela `logs`**

* `id` INTEGER PRIMARY KEY AUTOINCREMENT
* `timestamp` TEXT (ISO 8601)
* `day` TEXT (YYYY-MM-DD) — ułatwia agregację dzienną
* `src_ip` TEXT
* `src_port` INTEGER
* `dst_port` INTEGER
* `protocol` TEXT
* `event_type` TEXT — np. `connection`, `auth_attempt`, `http_request`, `command`, `file_upload`
* `raw` TEXT — surowe żądanie / payload (może być base64 jeśli binarne)
* `parsed` TEXT — opcjonalny znormalizowany / zparsowany fragment (np. request line, POST params)
* `classification` TEXT — jedna z: `brute_force`, `sql_injection`, `command_injection`, `scanning`, `file_upload_malicious`, `unknown`
* `confidence` REAL — wartość 0.0–1.0 (opcjonalnie)
* `details` TEXT — JSON z dodatkowymi info (np. liczba nieudanych prób, lista URI, wykryte słowa kluczowe)
* `headers` TEXT — JSON z dodatkowymi info o nagłówkach


**Tabela `daily_summary`**

* `day` TEXT PRIMARY KEY (YYYY-MM-DD)
* `total_events` INTEGER
* `by_class` TEXT — JSON: { "brute_force": n, "sql_injection": m, ... }
* `first_seen` TEXT
* `last_seen` TEXT

(Uwaga: dopuszczalne rozszerzenia — dodatkowa tabela `connections` itp.)

---

## Heurystyki / reguły klasyfikacji (5 klas) — przykłady

> *Zadaniem zespołu jest zaimplementować te (lub równoważne) reguły; można też dodać własne reguły i opisać je w sprawozdaniu. W zależności od protokołu, reguły mogą być inne, np. dla SMTP klasyfikacja spamu*

### 1) `brute_force` (atak słownikowy / brute-force logowania)

* Wskazanie: duża liczba prób logowania z tego samego IP w krótkim czasie.
* Przykładowa reguła: jeśli z jednego `src_ip` wystąpi **≥ 10 nieudanych prób logowania** w ciągu **5 sekund** → klasyfikuj zdarzenie jako `brute_force` (confidence 0.9).
* Dodatkowo: jeśli próby obejmują wiele różnych nazw użytkowników → podniesienie confidence.
* Dla SSH: loguj każdą próbę (username + success/fail + timestamp).

### 2) `sql_injection`

* Wskazanie: żądania HTTP zawierające wzorce SQL (np. `UNION SELECT`, `' OR '1'='1`, `--`, `; DROP TABLE`) lub odpowiedzi serwera zawierające błędy SQL.
* Przykładowa reguła: jeśli payload żądania POST/GET zawiera słowa kluczowe SQL OR specyficzne znaki `'--' ' OR ' UNION SELECT` → `sql_injection` (confidence 0.7–0.95 zależnie od dopasowania).
* Dodatkowo: jeśli po zapytaniu pojawił się w odpowiedzi tekst sugerujący błąd bazy (`SQL syntax`, `mysql_fetch`) → podnieść confidence.

### 3) `command_injection` / `remote_code_execution`

* Wskazanie: w żądaniach lub wpisanych komendach występują sekwencje systemowe (`;`, `&&`, backticks, polecenia `id`, `uname`, `nc`, `bash -i`) albo bezpośrednie polecenia wpisane w interaktywnym sesji (SSH).
* Przykładowa reguła: w polu `command` lub w parametrze HTTP występują ciągi typu `; ls`, `&& curl`, `| nc` → `command_injection` (confidence 0.85).
* Dla usług, które pozwalają na wpisywanie komend (np. fake shell) — każde polecenie zawierane w logach analizować pod kątem szkodliwych wzorców.

### 4) `scanning` (skanowanie / enumeracja / brute scanner)

* Wskazanie: wiele różnych zasobów / portów / URI odwiedzonych z jednego IP w krótkim czasie.
* Przykładowa reguła: jeśli z jednego IP wykonano **≥ 20 różnych żądań URI** lub **skan portów** w ciągu **60 sekund** → `scanning` (confidence 0.8).
* Dodatkowo: narzędzia typu nmap/dirb często generują charakterystyczne sekwencje nagłówków; można to wykorzystać.

### 5) `file_upload_malicious` (złośliwy upload / próba przesłania malware)

* Wskazanie: POST/PUT z dużym binarnym payloadem, pliki o podejrzanych rozszerzeniach (np. `.php`, `.phtml`, `.exe`) do katalogów uploadowych, lub nagłówki sugerujące upload (multipart/form-data) z treścią binarną.
* Przykładowa reguła: jeśli endpoint akceptuje upload i payload ma binarną zawartość z rozszerzeniem wykonywalnym lub „magic bytes” (np. `MZ`) → `file_upload_malicious` (confidence 0.8).
* Dodatkowo: sprawdź, czy wysłana zawartość zawiera patterny shellscriptów (`#!/bin/bash`) → podnieść confidence.

### `unknown` / `benign`

* Jeśli nie spełniono żadnej reguły: klasyfikuj jako `unknown` (confidence niska).
* Każda reguła powinna zapisywać `confidence` i `details` typu które wzorce dopasowano.

---

## Przykładowy `docker-compose.yml` (minimalny)

```yaml
version: "3.8"
services:
  honeypot:
    build: ./honeypot
    container_name: honeypot_service
    ports:
      - "2222:22"      # zmień zgodnie z protokołem, np. 80:80 dla HTTP
    volumes:
      - honeypot_data:/app/data   # tu trzymamy sqlite
    environment:
      - TZ=Europe/Warsaw
    networks:
      - honeynet

  logviewer:
    image: python:3.11-slim
    container_name: honeypot_logviewer
    command: ["tail", "-f", "/app/data/honeypot.log"]
    volumes:
      - honeypot_data:/app/data
    networks:
      - honeynet

volumes:
  honeypot_data:

networks:
  honeynet:
    driver: bridge
```

---

## Uzupełnienie — protokoły „trudniejsze" (SMB, RDP, VoIP, itp.)

Jeśli wylosowany protokół jest trudniejszy do samodzielnej emulacji (np. **SMB, RDP, VoIP**, albo inna skomplikowana usługa), student ma **możliwość** użycia gotowego obrazu kontenerowego z podatną implementacją tej usługi — **pod warunkiem** że:

1. Student podatny obraz w izolowanej sieci wewnętrznej (Docker network), **tylko** do testów w ramach zajęć.
2. Student implementuje **proxy** (forwarder / pośrednik) który:

   * przyjmuje wszystkie połączenia przychodzące z zewnątrz (porty wystawione na maszynie uczelnianej),
   * przekazuje ruch do kontenera z podatną usługą,
   * **loguje wszystkie interakcje** tak, jakby to był „prawdziwy” honeypot — wpisy do SQLite zgodne ze schematem `logs` (timestamp, src_ip, src_port, dst_port, protocol, event_type, raw/metadata, classification, details).
3. Proxy musi zapisywać przynajmniej **metadane połączenia** (źródłowe IP i port, rozmiar pakietów, timestampy, liczba sesji, ewentualne błędy/protokolarne komunikaty).

   * Jeżeli proxy może odczytać **treść** ruchu (np. protokół tekstowy albo można wykonać MITM legalnie i bezpiecznie), należy też zapisywać `raw`/payload (lub jego base64) i próbować stosować heurystyki klasyfikacji.
   * Jeśli ruch jest szyfrowany i nie dopuszcza się MITM (np. RDP/TLS), wystarczy zapisywać metadane + ewentualne dane jawne (np. nagłówki, handshake info). W sprawozdaniu należy opisać ograniczenia widoczności i jak to wpływa na klasyfikację.
4. Proxy musi być uruchamiane razem z podatnym obrazem pod `docker-compose` tak, żeby prowadzący mógł łatwo sprawdzić konfigurację (np. dwa serwisy w `docker-compose.yml`: `vulnerable_service` i `proxy`).
5. W sprawozdaniu student opisuje:

   * skąd pochodzi użyty obraz (link / źródło) i dlaczego go użyli,
   * jak działa proxy (technologia: socat, tinyproxy, custom Python TCP proxy, mitmproxy, RTP proxy itp.),
   * jakie dane są logowane i które dane nie są dostępne (np. zaszyfrowana treść),
   * jak zabezpieczyli środowisko (izolacja sieciowa, limitowanie ruchu, zgoda prowadzącego).
6. Uwaga etyczna i bezpieczeństwo: użycie podatnych obrazów i proxy **dozwolone wyłącznie** na maszynach uczelnianych i w ramach wyznaczonego testu — zabronione jest kierowanie takiego ruchu poza infrastrukturę uczelni.

### Praktyczne wskazówki techniczne (sugerowane podejścia)

* **Sieć**: utwórz oddzielną sieć Dockera (`honeynet`) w `docker-compose`. Wystaw tylko proxy na portach hosta; podatny obraz nie musi być wystawiony na hosta (tylko w sieci wewnętrznej).
* **Proxy prosty TCP**: dla protokołów TCP (RDP, SMB) wystarczy prosty TCP-forwarder/loger. Można użyć:

  * `socat` z wrapperem logującym, lub
  * prostego skryptu Python (asyncio) który `accept()` → `connect()` i zapisuje każdy bajt/fragment do pliku/DB.
* **Protocol-aware proxy**: dla VoIP (RTP/SIP) lub innych protokołów, rozważ użycie narzędzi specjalistycznych lub biblioteki, która parsuje SIP/RTP, aby wyciągnąć pola (From, To, Call-ID).
* **HTTP(S)**: dla HTTP użyj `mitmproxy` jeśli chcesz analizować zaszyfrowane treści (Tylko jeśli masz prawo i użytkownicy testują z zaakceptowanymi certyfikatami testowymi).
* **Zachowanie src_ip**: jeśli proxy działa na hoście i łączy się do kontenera, `src_ip` w połączeniu do podatnego kontenera będzie adresem proxy. To OK — proxy powinien logować oryginalne `src_ip` (IP klienta), bo to on je widzi na połączeniu przychodzącym.
* **Przykładowy flow**:

  1. Klient → proxy (host:port) — proxy zapisuje `src_ip`, `src_port`, timestamp.
  2. Proxy forwarduje do `vulnerable_service` (kontener).
  3. Proxy zapisuje odpowiedzi zwrotne, rozmiary pakietów, ewentualne pola protokołu.
  4. Proxy wykonuje heurystyczną analizę i `INSERT` do SQLite.

---

## Kryteria oceniania podczas prezentacji (suma 100 pkt)

#### 1. **Działająca emulacja protokołu — 25 pkt**
Usługa reaguje zgodnie z założeniami, umożliwia interakcję, obsługuje połączenia testowe.

#### 2. **Kompletne logowanie i trwałe przechowywanie (SQLite) — 20 pkt**
Rejestrowane są wszystkie zdarzenia, payloady, metadane i klasyfikacje.

#### 3. **Automatyczna klasyfikacja (implementacja reguł) — 20 pkt**
System poprawnie rozpoznaje wzorce ataków według zadanych heurystyk.

#### 4. **Dokumentacja i reproducibility — 10 pkt**
Kompletny `README`, możliwość łatwego uruchomienia przez `docker-compose up`.

#### 5. **Sprawozdanie i analiza wyników — 15 pkt**
Opis architektury, heurystyk, przykładowe logi, interpretacja wyników.

#### 6. **Etyczne wykonywanie testów & przygotowanie środowiska — 10 pkt**
Testy wyłącznie w środowisku uczelnianym, dobra izolacja i bezpieczeństwo.

---

## Dodatkowe wymagania dotyczące zaliczenia

### Prezentacja projektu
Projekt będzie **prezentowany na zajęciach** — każdy student przygotowuje krótką (ok. **10/15 minut**) prezentację, obejmującą:

- omówienie architektury honeypota,  
- pokaz (na żywo) działania i klasyfikacji zdarzeń,  
- analizę przykładowych logów i zidentyfikowanych typów ataków.

---

### Logi z testów
Należy dostarczyć **logi z co najmniej 2 dni symulowanych ataków**, zapisane w bazie **SQLite** oraz (opcjonalnie) w formacie **tekstowym lub JSON**.  
Logi mają służyć do oceny poprawności klasyfikacji i różnorodności zarejestrowanych zdarzeń.

---

### Repozytorium kodu
Kod źródłowy projektu musi być umieszczony w repozytorium:

**[https://git.wmi.amu.edu.pl](https://git.wmi.amu.edu.pl)**

W repozytorium o nazwie: honeypot_<protokół> np.: honeypot_ssh, honeypot_http_rag


---

### Maszyny uczelniane
Maszyny uczelniane do uruchamiania honeypotów są dostępne po zalogowaniu na:  
[https://cloud.wmi.amu.edu.pl](https://cloud.wmi.amu.edu.pl)

> (maszyna może mieć przedrostek `bin-` w zależności od konfiguracji kont)

bin-<login>, hasło do roota to bin2025. Adresy to bin-<login>.vm.wmi.amu.edu.pl

Domyślnie każda maszyna ma około **400 MB RAM-u**.  
Jeżeli w trakcie testów lub wdrożenia okaże się, że potrzebne są większe zasoby (RAM, CPU lub miejsce na dysku), należy skontaktować się z:

**helpdesk@wmi.amu.edu.pl**

z prośbą o przydzielenie dodatkowych zasobów.



---

## Przykładowe testy akceptacyjne (co prowadzący może sprawdzić)

* `docker-compose up` uruchamia usługę, baza pojawia się w wolumenie.
* Symulacja ataku SSH brute-force generuje w DB zdarzenia zaklasyfikowane jako `brute_force`.
* Wysyłka zapytań SQLi (np. `'?id=1 OR 1=1'`) powoduje wpis `sql_injection`.
* Skanowanie URI: wielu różnych URI z jednego IP → wpisy `scanning`.
* Upload pliku z rozszerzeniem `.php` do endpointu upload → `file_upload_malicious`.

---

## Wskazówki implementacyjne / sugestie

* Można zaimplementować prosty framework w Pythonie (Flask dla HTTP, socket dla prostych protokołów, paramiko/asyncssh dla SSH — opcjonalnie), najlepiej python - ale nie narzucamy technologii.
* Dbajcie o to, by `raw` payload nie przekraczał limitów (dla bardzo dużych uploadów zapisywać base64 lub tylko metadane).

---

## Przykładowy TCP proxy w Pythonie (asyncio) — minimalny, gotowy do użycia jako szablon

Poniższy skrypt implementuje prosty TCP forwarder (proxy) który:

* nasłuchuje na zadanym porcie,
* przekazuje ruch do `backend_host:backend_port`,
* loguje zdarzenia i bajty do SQLite (`logs`),
* zapisuje raw baz64 (dla bezpieczeństwa przy binarnym ruchu) i podstawowe metadane.

> UWAGA: to prosty przykład edukacyjny. W środowisku produkcyjnym należy dodać limity, obsługę błędów, sanityzację danych oraz mechanizmy rotacji logów.

**Plik: `proxy.py`**

```python
#!/usr/bin/env python3
import asyncio
import sqlite3
import base64
import json
from datetime import datetime

DB_PATH = '/app/data/honeypot.db'
BACKEND_HOST = 'vulnerable_service'
BACKEND_PORT = 3389  # zmień zgodnie z usługą
LISTEN_HOST = '0.0.0.0'
LISTEN_PORT = 3389

# --- helpery sqlite ---

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute('''
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        day TEXT,
        src_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol TEXT,
        event_type TEXT,
        raw TEXT,
        parsed TEXT,
        classification TEXT,
        confidence REAL,
        details TEXT
    )
    ''')
    cur.execute('''
    CREATE TABLE IF NOT EXISTS daily_summary (
        day TEXT PRIMARY KEY,
        total_events INTEGER,
        by_class TEXT,
        first_seen TEXT,
        last_seen TEXT
    )
    ''')
    conn.commit()
    conn.close()


def insert_log(record: dict):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute('''
    INSERT INTO logs (timestamp, day, src_ip, src_port, dst_port, protocol, event_type, raw, parsed, classification, confidence, details)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        record.get('timestamp'),
        record.get('day'),
        record.get('src_ip'),
        record.get('src_port'),
        record.get('dst_port'),
        record.get('protocol'),
        record.get('event_type'),
        record.get('raw'),
        record.get('parsed'),
        record.get('classification'),
        record.get('confidence'),
        record.get('details'),
    ))
    conn.commit()
    conn.close()

# --- prosty forwarder ---

async def handle_client(local_reader, local_writer):
    peer = local_writer.get_extra_info('peername')
    if peer:
        src_ip, src_port = peer[0], peer[1]
    else:
        src_ip, src_port = 'unknown', 0

    timestamp = datetime.utcnow().isoformat()
    day = timestamp.split('T')[0]

    # Połącz z backendem
    try:
        remote_reader, remote_writer = await asyncio.open_connection(BACKEND_HOST, BACKEND_PORT)
    except Exception as e:
        # log failed connect
        insert_log({
            'timestamp': timestamp,
            'day': day,
            'src_ip': src_ip,
            'src_port': src_port,
            'dst_port': BACKEND_PORT,
            'protocol': 'tcp',
            'event_type': 'connect_failed',
            'raw': '',
            'parsed': '',
            'classification': 'unknown',
            'confidence': 0.0,
            'details': json.dumps({'error': str(e)}),
            'headers' : ''
        })
        local_writer.close()
        await local_writer.wait_closed()
        return

    # Log connection open
    insert_log({
        'timestamp': timestamp,
        'day': day,
        'src_ip': src_ip,
        'src_port': src_port,
        'dst_port': BACKEND_PORT,
        'protocol': 'tcp',
        'event_type': 'connection_open',
        'raw': '',
        'parsed': '',
        'classification': 'unknown',
        'confidence': 0.0,
        'details': json.dumps({'note': 'connection opened to backend'}),
        'headers' : ''

    })

    async def forward(reader, writer, direction):
        # direction: 'c2s' or 's2c'
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()

                # log chunk
                b64 = base64.b64encode(data).decode('ascii')
                insert_log({
                    'timestamp': datetime.utcnow().isoformat(),
                    'day': datetime.utcnow().isoformat().split('T')[0],
                    'src_ip': src_ip,
                    'src_port': src_port,
                    'dst_port': BACKEND_PORT,
                    'protocol': 'tcp',
                    'event_type': 'data_'+direction,
                    'raw': b64,
                    'parsed': '',
                    'classification': 'unknown',
                    'confidence': 0.0,
                    'details': json.dumps({'len': len(data)}),
                    'headers' : ''

                })
        except Exception as e:
            insert_log({
                'timestamp': datetime.utcnow().isoformat(),
                'day': datetime.utcnow().isoformat().split('T')[0],
                'src_ip': src_ip,
                'src_port': src_port,
                'dst_port': BACKEND_PORT,
                'protocol': 'tcp',
                'event_type': 'forward_error',
                'raw': '',
                'parsed': '',
                'classification': 'unknown',
                'confidence': 0.0,
                'details': json.dumps({'error': str(e)}),
                'headers' : ''

            })

    # Uruchom dwie korutyny forwardujące dane w obie strony
    task1 = asyncio.create_task(forward(local_reader, remote_writer, 'c2s'))
    task2 = asyncio.create_task(forward(remote_reader, local_writer, 's2c'))

    await asyncio.gather(task1, task2)

    # Zakończenie sesji — log
    insert_log({
        'timestamp': datetime.utcnow().isoformat(),
        'day': datetime.utcnow().isoformat().split('T')[0],
        'src_ip': src_ip,
        'src_port': src_port,
        'dst_port': BACKEND_PORT,
        'protocol': 'tcp',
        'event_type': 'connection_closed',
        'raw': '',
        'parsed': '',
        'classification': 'unknown',
        'confidence': 0.0,
        'details': json.dumps({'note': 'connection closed'}),
        'headers' : ''
    })

    try:
        local_writer.close()
        remote_writer.close()
        await local_writer.wait_closed()
        await remote_writer.wait_closed()
    except Exception:
        pass

async def main():
    init_db()
    server = await asyncio.start_server(handle_client, LISTEN_HOST, LISTEN_PORT)
    addrs = ', '.join(str(sock.getsockname()) for sock in server.sockets)
    print(f'Proxy listening on {addrs}, forwarding to {BACKEND_HOST}:{BACKEND_PORT}')
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print('Shutting down')
```

---

## Dockerfile dla proxy (przykład)

**Plik: `proxy/Dockerfile`**

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY proxy.py /app/proxy.py
RUN pip install --no-cache-dir aiofiles
VOLUME ["/app/data"]
CMD ["python", "/app/proxy.py"]
```