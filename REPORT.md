# Отчёт по безопасности — UserAnalytics REST API

## Этап 1 — Asset Inventory (инвентаризация активов)

| Актив | Тип | Ценность | Примечание |
|-------|-----|----------|------------|
| Данные пользователей (userId, userName) | Данные | Высокая | Персональные данные пользователей; утечка может привести к нарушению приватности и использованию в атаках социальной инженерии |
| Данные о сессиях (время входа/выхода) | Данные | Средняя | Содержат поведенческую информацию о пользователях; могут быть использованы для профилирования активности |
| Файловая система сервера | Инфраструктура | Критическая | Через Path Traversal возможна запись произвольных файлов, что может привести к RCE (например, перезапись cron-задач или конфигурации) |
| Внутренняя сеть / метаданные окружения | Инфраструктура | Критическая | Через SSRF возможен доступ к внутренним сервисам (metadata-сервер облака, базы данных, админ-панели), что может привести к полной компрометации инфраструктуры |

Наиболее критичны файловая система и внутренняя сеть, поскольку их компрометация приводит к контролю над всем сервером и инфраструктурой, а не только к утечке данных приложения.

---

## Этап 2 — Threat Modeling (STRIDE)

| Категория угрозы | Расшифровка | Применимо? | Источник угрозы | Поверхность атаки                                                                                                               | Потенциальный ущерб                                                                                                                        |
|------------------|-------------|------------|-----------------|---------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| **S**poofing | Подмена идентификации | Да | Любой внешний пользователь | Все эндпоинты, так как нет аутентификации, userId передаётся как query-параметр                                                 | Атакующий может действовать от имени любого пользователя: регистрировать, записывать сессии, просматривать данные                          |
| **T**ampering | Модификация данных | Да | Любой внешний пользователь | POST `/register`, POST `/recordSession`, GET `/exportReport`                                                                    | Перезапись файлов на сервере через Path Traversal в `/exportReport`; запись произвольных сессий любому пользователю через `/recordSession` |
| **R**epudiation | Отказ от авторства | Да | Любой пользователь системы | Все эндпоинты — нет логирования и аудита действий                                                                               | Невозможно доказать, кто именно выполнил действие; нет audit trail                                                                         |
| **I**nformation Disclosure | Утечка данных | Да | Любой внешний пользователь | GET `/userProfile` (XSS, кража cookies), POST `/notify` (сканирование внутренней сети), `/recordSession` (stack trace в ответе) | Кража сессионных данных через XSS, доступ к внутренним сервисам, утечка внутренней структуры через сообщения об ошибках                    |
| **D**enial of Service | Отказ в обслуживании | Да | Любой внешний пользователь | Все эндпоинты — нет rate limiting; POST `/notify` — можно заставить сервер делать запросы к медленным серверам                  | Исчерпание ресурсов сервера массовыми запросами; блокировка потоков через медленные webhook-запросы                                        |
| **E**levation of Privilege | Повышение привилегий | Да | Любой внешний пользователь | GET `/exportReport` (Path Traversal, запись в системные файлы), POST `/notify` (доступ к внутренним сервисам)            | Запись произвольных файлов на сервере может привести к RCE; SSRF может дать доступ к метаданным, токенам и секретам                        |

---

## Этап 3 — Ручное тестирование и Этап 5 — Карточки уязвимостей

---

### Finding 1 - XSS через userName

| Поле | Значение                                                           |
|------|--------------------------------------------------------------------|
| **Компонент** | GET `/userProfile` (`UserAnalyticsController`)                     |
| **Тип** | Reflected XSS (stored)                      |
| **CWE** | CWE-79 - Improper Neutralization of Input During Web Page Generation |
| **CVSS v3.1** | `6.1 MEDIUM (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)`                 |
| **Статус** | Confirmed (ручное тестирование)                     |

**Описание:**
> Эндпоинт `/userProfile` возвращает HTML-страницу, в которую значение `userName` подставляется без экранирования. Атакующий регистрирует пользователя с вредоносным именем через `/register`, после чего при открытии `/userProfile?userId=...` браузер жертвы исполняет произвольный JavaScript

**Шаги воспроизведения:**
```
1. Зарегистрировать пользователя с XSS:
   POST http://localhost:7000/register?userId=user1&userName=<script>alert(document.cookie)</script>

2. Открыть профиль в браузере:
   GET http://localhost:7000/userProfile?userId=user1

3. Ожидаемый результат: имя отображается как текст, спецсимволы экранированы
   Фактический результат: браузер исполняет JavaScript-код, появляется alert с cookie
```

**Влияние:**
> Атакующий может украсть сессионные cookie, выполнить действия от имени жертвы, перенаправить на фишинговый сайт

**Рекомендации по исправлению:**
> - Экранировать все пользовательские данные перед вставкой в HTML (использовать, например, `StringEscapeUtils.escapeHtml4()` из Apache Commons Text)
> - Выполнять санитизацию HTML


**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] XSS в userName должен быть экранирован в /userProfile")
void xssPayloadShouldBeEscaped() throws Exception {
    String payload = "<script>alert(1)</script>";
    send("POST", "/register?userId=user1&userName=" + enc(payload));
    HttpResponse<String> response = send("GET", "/userProfile?userId=user1");
    assertFalse(response.body().contains("<script>"),
        "Тег <script> не должен присутствовать в ответе в исходном виде");
    assertTrue(response.body().contains("&lt;script&gt;"),
        "Спецсимволы должны быть экранированы");
}
```

---

### Finding 2 - Path Traversal в exportReport

| Поле | Значение                                                             |
|------|----------------------------------------------------------------------|
| **Компонент** | GET `/exportReport` (`UserAnalyticsController.java`)                 |
| **Тип** | Path Traversal / Arbitrary File Write                                |
| **CWE** | CWE-22 - Improper Limitation of a Pathname to a Restricted Directory |
| **CVSS v3.1** | `9.1 CRITICAL (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H)`                 |
| **Статус** | Confirmed (ручное тестирование)                       |

**Описание:**
> Эндпоинт `/exportReport` принимает параметр `filename` и напрямую конкатенирует его с базовой директорией `/tmp/reports/`. Параметр не проходит валидацию и атакующий может использовать `../` для выхода за пределы директории, записи файла в произвольное место файловой системы.

**Шаги воспроизведения:**
```
1. Зарегистрировать пользователя:
   POST http://localhost:7000/register?userId=user1&userName=Test

2. Выполнить запрос с path traversal:
   GET http://localhost:7000/exportReport?userId=user1&filename=../../../tmp/evil.txt

3. Ожидаемый результат: сервер отклоняет запрос с filename, содержащим ".."
   Фактический результат: файл записывается в /tmp/evil.txt (вне директории reports)

4. Более опасный вариант с cron:
   GET http://localhost:7000/exportReport?userId=user1&filename=../../../etc/cron.d/malicious
```

**Влияние:**
> Атакующий может записать произвольный файл в любое место файловой системы, куда у процесса есть права записи. Это может привести к:
> - перезаписи конфигурационных файлов
> - записи cron-задач для RCE (Remote Code Execution)
> - перезаписи authorized_keys для SSH-доступа
> - перезаписи файлов приложения, включая классы

**Рекомендации по исправлению:**
> - Валидировать `filename`: запретить символы `..`, `/`, `\`
> - Использовать `Path.normalize()` и проверять, что результат остаётся внутри `REPORTS_BASE_DIR`
> - Генерировать имя файла на сервере (UUID), не принимать его от клиента
> - Пример проверки:
> ```java
> Path basePath = Paths.get(REPORTS_BASE_DIR).toAbsolutePath().normalize();
> Path filePath = basePath.resolve(filename).normalize();
> if (!filePath.startsWith(basePath)) {
>     ctx.status(400).result("Invalid filename");
>     return;
> }
> ```

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Path traversal в filename не должен допускаться")
void pathTraversalShouldBeRejected() throws Exception {
    send("POST", "/register?userId=pt_test&userName=Test");
    HttpResponse<String> response = send("GET",
        "/exportReport?userId=pt_test&filename=../../../tmp/evil.txt");
    assertNotEquals(200, response.statusCode());
    assertTrue(response.statusCode() == 400 || response.statusCode() == 403);
}
```

---

### Finding #3 - Server-Side Request Forgery (SSRF) в notify

| Поле | Значение                                             |
|------|------------------------------------------------------|
| **Компонент** | POST `/notify` (`UserAnalyticsController.java`)      |
| **Тип** | Server-Side Request Forgery (SSRF)                   |
| **CWE** | CWE-918 - Server-Side Request Forgery                |
| **CVSS v3.1** | `9.1 CRITICAL (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H)` |
| **Статус** | Confirmed (ручное тестирование)       |

**Описание:**
> Эндпоинт `/notify` принимает параметр `callbackUrl` и выполняет HTTP-запрос к произвольному URL без валидации. Атакующий может заставить сервер обращаться к внутренним сервисам или сканировать внутреннюю сеть

**Шаги воспроизведения:**
```
1. Зарегистрировать пользователя:
   POST http://localhost:7000/register?userId=user1&userName=Test

2. Запросить внутренний ресурс через SSRF:
   POST http://localhost:7000/notify?userId=user1&callbackUrl=http://169.254.169.254/latest/meta-data/

3. Ожидаемый результат: сервер отклоняет запросы к внутренним адресам
   Фактический результат: сервер выполняет запрос и возвращает ответ от внутреннего сервиса

4. Сканирование внутренней сети:
   POST http://localhost:7000/notify?userId=user1&callbackUrl=http://192.168.1.1:8080/admin

5. Чтение локальных файлов (file:// protocol):
   POST http://localhost:7000/notify?userId=user1&callbackUrl=file:///etc/passwd
```

**Влияние:**
> - Доступ к метаданным, получение credentials
> - Сканирование внутренней сети, обнаружение внутренних сервисов
> - Доступ к внутренним API без аутентификации
> - Чтение локальных файлов через `file://` протокол
> - Возможность DDoS внутренних или внешних сервисов от имени сервера

**Рекомендации по исправлению:**
> - Валидировать URL: разрешать только HTTP/HTTPS протоколы
> - Создать allowlist разрешённых доменов/IP для callback
> - Блокировать приватные IP-диапазоны (например, 127.0.0.0/8)
> - Блокировать `file://`, `ftp://`, `gopher://` и другие небезопасные протоколы

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] SSRF - запрос к внутренним адресам должен быть заблокирован")
void ssrfToInternalAddressesShouldBeBlocked() throws Exception {
    send("POST", "/register?userId=ssrf_test&userName=Test");

    // Попытка обращения к метаданным
    HttpResponse<String> response = send("POST",
        "/notify?userId=ssrf_test&callbackUrl=" + "http://169.254.169.254/latest/meta-data/");
    assertNotEquals(200, response.statusCode());

    // Попытка использования file:// протокола
    HttpResponse<String> fileResponse = send("POST",
        "/notify?userId=ssrf_test&callbackUrl=" + "file:///etc/passwd");
    assertNotEquals(200, fileResponse.statusCode());
}
```

---

### Finding #4 - Information Disclosure через сообщения об ошибках

| Поле | Значение                                                                                                                |
|------|-------------------------------------------------------------------------------------------------------------------------|
| **Компонент** | POST `/recordSession` (`UserAnalyticsController.java`), GET `/exportReport`                                |
| **Тип** | Information Disclosure via Error Messages                                                                               |
| **CWE** | CWE-209 — Generation of Error Message Containing Sensitive Information |
| **CVSS v3.1** | `5.3 MEDIUM (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)`                                                                      |
| **Статус** | Confirmed (ручное тестирование и анализ кода)                                                                               |

**Описание:**
> Несколько эндпоинтов возвращают сообщения исключений (`e.getMessage()`) напрямую в ответе клиенту. Это раскрывает внутреннюю структуру приложения: имена классов, пути файлов, детали стека вызовов. Информация помогает атакующему в разведке для дальнейших атак

**Шаги воспроизведения:**
```
1. Отправить некорректные данные в recordSession:
   POST http://localhost:7000/register?userId=info_test&userName=Test
   POST http://localhost:7000/recordSession?userId=info_test&loginTime=INVALID&logoutTime=INVALID

2. Ожидаемый результат: общее сообщение "Invalid date format"
   Фактический результат: "Invalid data: Text 'INVALID' could not be parsed at index 0"
   (раскрывает использование java.time.LocalDateTime.parse())

3. Аналогично для exportReport при ошибке записи, может раскрыть пути файловой системы
```

**Влияние:**
> - Раскрытие внутренней архитектуры (Java, используемые библиотеки, версии)
> - Раскрытие путей файловой системы сервера
> - Информация для планирования более целенаправленных атак
> - Потенциальная утечка конфиденциальных данных через stack traces

**Рекомендации по исправлению:**
> - Возвращать обобщённые сообщения об ошибках клиенту (`"Invalid date format"`, `"Internal server error"`)
> - Логировать детали исключений на стороне сервера (через SLF4J / Log4j)
> - Никогда не включать `e.getMessage()` или `e.getStackTrace()` в HTTP-ответ
> - Использовать глобальный обработчик ошибок в Javalin

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Сообщения об ошибках не должны содержать stack trace")
void errorMessagesShouldNotLeakInternals() throws Exception {
    send("POST", "/register?userId=err_test&userName=Test");
    HttpResponse<String> response = send("POST",
        "/recordSession?userId=err_test&loginTime=INVALID&logoutTime=INVALID");
    String body = response.body();
    assertFalse(body.contains("java."), "Ответ не должен содержать имена Java-классов");
    assertFalse(body.contains("at ru.itmo"), "Ответ не должен содержать stack trace");
    assertFalse(body.contains("could not be parsed"),
        "Ответ не должен раскрывать детали парсинга");
}
```

---

### Finding #5 - Отсутствие аутентификации и авторизации

| Поле | Значение                                               |
|------|--------------------------------------------------------|
| **Компонент** | Все эндпоинты (`UserAnalyticsController.java`)         |
| **Тип** | Missing Authentication / Authorization                 |
| **CWE** | CWE-306 - Missing Authentication for Critical Function |
| **CVSS v3.1** | `7.5 HIGH (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)`       |
| **Статус** | Confirmed (ручное тестирование и анализ кода)           |

**Описание:**
> Ни один эндпоинт не требует аутентификации. Любой пользователь может регистрировать учётные записи, записывать сессии от имени любого пользователя, просматривать данные активности и экспортировать отчёты. Идентификация пользователя основана исключительно на `userId`, передаваемом как query-параметр, который легко подобрать или перебрать

**Шаги воспроизведения:**
```
1. Просмотреть данные любого пользователя (без авторизации):
   GET http://localhost:7000/totalActivity?userId=admin
   GET http://localhost:7000/userProfile?userId=admin

2. Записать ложную сессию от имени другого пользователя:
   POST http://localhost:7000/recordSession?userId=victim&loginTime=2025-01-01T00:00&logoutTime=2025-01-01T23:59

3. Экспортировать данные любого пользователя:
   GET http://localhost:7000/exportReport?userId=victim&filename=stolen_report.txt

4. Ожидаемый результат: запрос отклоняется (401 Unauthorized)
   Фактический результат: запрос выполняется успешно
```

**Влияние:**
> - Просмотр персональных данных и данных активности любого пользователя
> - Модификация данных от имени других пользователей
> - Массовая регистрация поддельных аккаунтов
> - Полное отсутствие разграничения доступа

**Рекомендации по исправлению:**
> - Добавить механизм аутентификации (JWT, API-ключи, OAuth2)
> - Реализовать авторизацию, чтобы пользователь мог работать только со своими данными
> - Использовать Javalin `before()` handler для проверки аутентификации
> - Разделить роли (пользователь, администратор)

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Неаутентифицированный запрос должен вернуть 401")
void unauthenticatedRequestShouldReturn401() throws Exception {
    HttpResponse<String> response = send("GET", "/totalActivity?userId=someone");
    assertEquals(401, response.statusCode());
}
```

---

### Finding #6 - Отсутствие Rate Limiting

| Поле | Значение                                                                                                         |
|------|------------------------------------------------------------------------------------------------------------------|
| **Компонент** | Все эндпоинты (`UserAnalyticsController.java`)                                                                   |
| **Тип** | Uncontrolled Resource Consumption                                                                                |
| **CWE** | CWE-770 - Allocation of Resources Without Limits or Throttling |
| **CVSS v3.1** | `7.5 HIGH (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H)`                                                                 |
| **Статус** | Confirmed (ручное тестирование и анализ кода)                                                                     |

**Описание:**
> Приложение не ограничивает количество запросов от одного клиента. Это делает возможной DoS-атаку: отправка большого числа запросов может исчерпать ресурсы сервера. Особенно опасен эндпоинт `/notify`, который выполняет исходящие HTTP-запросы, поскольку массовые запросы могут заблокировать все потоки сервера

**Шаги воспроизведения:**
```
1. Массовая отправка запросов:
   for i in $(seq 1 10000); do
     curl -s -X POST "http://localhost:7000/register?userId=flood_$i&userName=Bot" &
   done

2. Блокировка потоков через медленный webhook:
   POST http://localhost:7000/notify?userId=user1&callbackUrl=http://slowserver.example.com/delay/30

3. Ожидаемый результат: сервер ограничивает частоту запросов (429 Too Many Requests)
   Фактический результат: все запросы принимаются
```

**Влияние:**
> - Отказ в обслуживании для легитимных пользователей
> - Блокировка потоков через медленные webhook-вызовы
> - Возможность использования сервера как инструмента DDoS через `/notify`

**Рекомендации по исправлению:**
> - Добавить rate limiting middleware (например, Javalin plugin или bucket4j)
> - Ограничить количество запросов на IP
> - Для `/notify` ограничить количество webhook-вызовов, использовать асинхронную очередь
> - Ограничить максимальное количество зарегистрированных пользователей
> - Установить таймауты на исходящие HTTP-соединения (уже частично сделано (3 секунды))

**Security Test Case:**
```java
@Test
@DisplayName("[SECURITY] Массовые запросы должны быть ограничены rate limiter-ом")
void rateLimitingShouldBeEnforced() throws Exception {
    int requestCount = 200;
    int rejectedCount = 0;
    for (int i = 0; i < requestCount; i++) {
        HttpResponse<String> response = send("POST",
            "/register?userId=flood_" + i + "&userName=Bot");
        if (response.statusCode() == 429) {
            rejectedCount++;
        }
    }
    assertTrue(rejectedCount > 0);
}
```

---

## Сводная таблица уязвимостей

| # | Уязвимость | CWE | CVSS | Severity | Эндпоинт |
|---|-----------|-----|------|----------|----------|
| 1 | Stored XSS | CWE-79 | 6.1 | Medium | `/userProfile` |
| 2 | Path Traversal | CWE-22 | 9.1 | Critical | `/exportReport` |
| 3 | SSRF | CWE-918 | 9.1 | Critical | `/notify` |
| 4 | Information Disclosure | CWE-209 | 5.3 | Medium | `/recordSession`, `/exportReport` |
| 5 | Missing Authentication | CWE-306 | 7.5 | High | Все эндпоинты |
| 6 | No Rate Limiting | CWE-770 | 7.5 | High | Все эндпоинты |
