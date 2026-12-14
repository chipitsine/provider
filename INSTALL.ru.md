[English](INSTALL.md) | **Русский**

# Сборка и установка gost-provider

1. [Требования](#требования)
2. [Сборка OpenSSL](#сборка-openssl)
3. [Сборка провайдера](#сборка-провайдера)
4. [Параметры сборки](#параметры-сборки)
5. [Установка](#установка)
6. [Подключение провайдера](#подключение-провайдера)
7. [Проверка установки](#проверка-установки)
8. [Примеры использования](#примеры-использования)
9. [Утилиты gostsum и gost12sum](#утилиты-gostsum-и-gost12sum)

Основная платформа — Linux: на ней провайдер собирается и тестируется в
CI (x86_64 и arm64, gcc и clang). Под Windows провайдер можно собрать
двумя способами: в самой Windows компилятором MSVC или в Linux
кросс-компилятором MinGW-w64.

## Требования

- Исходный OpenSSL версии, для которой в [`patches/`](patches/)
  есть соответствующий файл (таблица версий — в следующем разделе). OpenSSL без патча, в
  том числе из дистрибутива, не подойдёт: провайдер с ним не собирается и
  не работает.
- CMake 3.18 или новее.

### Linux

- Компилятор C (gcc или clang), `make`, `git`, `patch`.
- Perl 5 со стандартными модулями: `Configure` в OpenSSL — Perl-скрипт.
- Необязательно, для Perl-части тестов провайдера: `prove` и модуль
  `Test2::V0`.

Debian/Ubuntu:

```sh
sudo apt install build-essential git patch perl cmake libtest2-suite-perl
```

Fedora/RHEL:

```sh
sudo dnf install gcc make git patch perl-core cmake perl-Test2-Suite
```

### Windows (MSVC)

- Visual Studio 2019 или новее либо Build Tools for Visual Studio с
  компонентом разработки на C/C++ (компилятор MSVC, `nmake`).
- Perl для Windows, например Strawberry Perl. Perl из MSYS2 или из Git
  for Windows для целей OpenSSL `VC-*` не подходит.
- NASM — для ассемблерного кода OpenSSL (либо конфигурируйте OpenSSL с
  `no-asm`).
- Git for Windows.

Все команды выполняйте в «x64 Native Tools Command Prompt for VS» — она
настраивает окружение компилятора.

### Windows: кросс-сборка в Linux (MinGW-w64)

Помимо требований для Linux (см. выше):

- кросс-компилятор MinGW-w64 для x86_64 (`x86_64-w64-mingw32-gcc`);
- необязательно — Wine: через него CMake выполняет проверочные программы
  при настройке, а ctest запускает тесты провайдера.

Debian/Ubuntu:

```sh
sudo apt install gcc-mingw-w64-x86-64 wine wine64
```

Fedora:

```sh
sudo dnf install mingw64-gcc wine
```

## Сборка OpenSSL

Провайдер опирается на правки в libcrypto/libssl, которые нельзя сделать
через провайдерный API: регистрацию криптонаборов TLS, поддержку ключей
провайдера в CMS и PKCS#7, штампы времени и идентификаторы объектов ГОСТ.
Для каждой поддерживаемой версии OpenSSL есть свой патч:

| OpenSSL | Патч |
|---|---|
| 4.1.1 | `patches/openssl-4.1.1.patch` |
| 4.0.4 | `patches/openssl-4.0.4.patch` |
| 4.0.3 | `patches/openssl-4.0.3.patch` |

Патчи под новые версии OpenSSL добавляются в `patches/` по мере выхода
этих версий. Что именно меняет каждый патч, описано в
[patches/README.md](patches/README.md).

Устанавливайте OpenSSL с патчем в отдельный каталог, а не вместо
системного: остальная система продолжит пользоваться системными
библиотеками, а `openssl` из этой сборки найдёт свои библиотеки через rpath.

### Linux

```sh
V=4.1.1
PREFIX=/opt/openssl-gost

git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < /path/to/gost-provider/patches/openssl-$V.patch

./Configure shared \
    --prefix=$PREFIX \
    --openssldir=$PREFIX/ssl \
    --libdir=lib64 \
    -Wl,-rpath,$PREFIX/lib64
make -j"$(nproc)"
sudo make install_sw install_ssldirs
```

`install_sw` устанавливает библиотеки, заголовки и программу `openssl`;
`install_ssldirs` добавляет каталог `$PREFIX/ssl` со стандартным
`openssl.cnf`. Те же шаги выполняет скрипт CI
[`.github/build-openssl.sh`](.github/build-openssl.sh).

Замечания:

- `--libdir` и rpath должны указывать на один и тот же каталог. `lib64` —
  то, что OpenSSL выбирает на 64-битном Linux по умолчанию; `--libdir=lib`
  вместе с `-Wl,-rpath,$PREFIX/lib` работает так же.
- Чтобы установить без прав root, возьмите каталог в домашней директории,
  например `PREFIX=$HOME/opt/openssl-gost`, и запускайте
  `make install_sw install_ssldirs` без `sudo`.
- Для отладки провайдера вместе с OpenSSL добавьте к `./Configure` ключ
  `-d` (`--debug`) — получится отладочная сборка самого OpenSSL.

### Windows (MSVC)

```bat
set V=4.1.1
set PREFIX=C:\openssl-gost

git clone -c core.autocrlf=false --depth 1 -b openssl-%V% https://github.com/openssl/openssl.git
cd openssl
git apply C:\path\to\gost-provider\patches\openssl-%V%.patch

perl Configure VC-WIN64A --prefix=%PREFIX% --openssldir=%PREFIX%\ssl
nmake
nmake install_sw install_ssldirs
```

- Клонируйте и OpenSSL, и gost-provider с `core.autocrlf=false`. Если в
  рабочем каталоге окажутся переводы строк CRLF, патч не применится.
- В Windows нет rpath. DLL OpenSSL устанавливаются в `%PREFIX%\bin`;
  добавьте этот каталог в `PATH`, чтобы `openssl.exe`, тесты провайдера и
  ваши программы загружали библиотеки с патчем, а не какой-нибудь
  другой OpenSSL, найденный в системе.
- Установка в `C:\Program Files` требует командной строки с правами
  администратора; для каталога вроде `C:\openssl-gost` они не нужны.

### Windows: кросс-сборка в Linux (MinGW-w64)

```sh
V=4.1.1
PREFIX=$HOME/opt/openssl-gost-mingw64

git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < /path/to/gost-provider/patches/openssl-$V.patch

./Configure mingw64 shared \
    --cross-compile-prefix=x86_64-w64-mingw32- \
    --prefix=$PREFIX \
    --openssldir=$PREFIX/ssl \
    --libdir=lib
make -j"$(nproc)"
make install_sw install_ssldirs
```

- `mingw64` — цель OpenSSL для 64-битной Windows. `--cross-compile-prefix`
  задаёт префикс имён программ кросс-компилятора (`x86_64-w64-mingw32-gcc`,
  `x86_64-w64-mingw32-windres` и т. д.).
- Результат такой же, как при сборке в Windows: DLL (`libcrypto-*.dll`,
  `libssl-*.dll`) и `openssl.exe` в `$PREFIX/bin`, библиотеки импорта
  `*.dll.a` в `$PREFIX/lib`, модули OpenSSL в `$PREFIX/lib/ossl-modules`.
  rpath не нужен.
- Каталоги OPENSSLDIR и MODULESDIR, зашитые в библиотеки, — пути на
  Linux-машине (`$PREFIX/...`), в Windows их нет. Как запускать такую
  сборку в Windows, описано в разделе [«Установка»](#установка).

### Проверка патча

Патч определяет макрос `OPENSSL_GOST_PATCH` в `<openssl/opensslv.h>`.
Сборка провайдера проверяет его наличие, а сам провайдер отказывается
загружаться в OpenSSL без патча (`openssl not patched for gost-provider`).

## Сборка провайдера

### Linux

```sh
cd gost-provider
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/openssl-gost
cmake --build build -j"$(nproc)"
```

`OPENSSL_ROOT_DIR` указывает CMake на OpenSSL с патчем. Без него CMake
найдёт системный OpenSSL и остановится с ошибкой, потому что в системном
OpenSSL патча нет.

Тип сборки по умолчанию — `RelWithDebInfo`. Для отладочной сборки
добавьте к первому вызову `cmake` параметр `-DCMAKE_BUILD_TYPE=Debug`,
для оптимизированной без отладочной информации —
`-DCMAKE_BUILD_TYPE=Release`.

По умолчанию сборка заодно запускает тесты и завершается ошибкой, если
какой-то тест не прошёл. Запустить тесты вручную:

```sh
ctest --test-dir build --output-on-failure
```

Результаты сборки лежат в `build/bin`: модуль провайдера `gost.so` и тот же
код в виде разделяемой библиотеки `libgost.so`.

### Windows (MSVC)

```bat
cd gost-provider
cmake -S . -B build -DOPENSSL_ROOT_DIR=C:\openssl-gost
cmake --build build --config Release
```

- Генератор Visual Studio собирает несколько конфигураций из одного
  каталога сборки, поэтому тип сборки задаётся ключом `--config` при
  сборке, а не через `CMAKE_BUILD_TYPE`. Без `--config` собирается
  `Debug`.
- Результаты лежат в `build\bin\<конфигурация>`, например
  `build\bin\Release\gost.dll`, отладочная информация — в `gost.pdb`.
  Вариант в виде библиотеки (`libgost`) с MSVC не собирается.
- Во время тестов `%PREFIX%\bin` должен быть в `PATH` (см. выше).
  Perl-часть тестов под Windows пропускается. Запустить тесты вручную:
  `ctest --test-dir build -C Release --output-on-failure`.

### Windows: кросс-сборка в Linux (MinGW-w64)

Файл тулчейна CMake, например `mingw64.cmake`:

```cmake
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
# Необязательно: выполнять собранные программы через Wine
set(CMAKE_CROSSCOMPILING_EMULATOR wine)
```

```sh
PREFIX=$HOME/opt/openssl-gost-mingw64

cd gost-provider
cmake -S . -B build-mingw64 \
    -DCMAKE_TOOLCHAIN_FILE=/path/to/mingw64.cmake \
    -DOPENSSL_ROOT_DIR=$PREFIX \
    -DCMAKE_INSTALL_PREFIX=$PREFIX
cmake --build build-mingw64 -j"$(nproc)"
```

- При настройке CMake компилирует и запускает две проверочные программы
  (допустимость невыровненного доступа к памяти и наличие
  `_addcarry_u64`). С `CMAKE_CROSSCOMPILING_EMULATOR` они выполняются
  через Wine. Без Wine CMake остановится и перечислит кэш-переменные,
  которые нужно задать вручную (`RELAXED_ALIGNMENT_EXITCODE`,
  `ADDCARRY_U64_EXITCODE` и связанные с ними); для x86_64 код возврата
  обеих проверок — `0`.
- Тесты провайдера — это программы для Windows. С Wine ctest запускает
  их через него; чтобы Wine нашёл DLL OpenSSL, задайте
  `export WINEPATH=$PREFIX/bin`. Без Wine собирайте с `-DTESTS=OFF`,
  иначе сборка попытается запустить тесты и завершится ошибкой.
  Perl-часть тестов при сборке под Windows пропускается.
- Результаты лежат в `build-mingw64/bin`: модуль провайдера `gost.dll` и
  вариант в виде библиотеки `libgost.dll` (в отличие от MSVC, с MinGW он
  собирается).
- При кросс-сборке CMake не может спросить у `openssl version -m`, где
  OpenSSL ищет модули, и ставит модуль в
  `<CMAKE_INSTALL_PREFIX>/lib/ossl-modules`. Поэтому в примере
  `CMAKE_INSTALL_PREFIX` совпадает с каталогом OpenSSL; другой каталог
  можно задать через `-DOPENSSL_MODULES_DIR`.

## Параметры сборки

Параметры передаются при первом вызове `cmake` в виде `-D<ПАРАМЕТР>=<значение>`.

| Параметр | По умолчанию | Назначение |
|---|---|---|
| `OPENSSL_ROOT_DIR` | — | Каталог установки OpenSSL с патчем |
| `OPENSSL_MODULES_DIR` | из `openssl version -m` | Куда устанавливать модуль провайдера |
| `CMAKE_BUILD_TYPE` | `RelWithDebInfo` | Тип сборки: `Debug`, `Release`, `RelWithDebInfo`, `MinSizeRel` (многоконфигурационные генераторы, например Visual Studio, его не используют) |
| `CMAKE_INSTALL_PREFIX` | `/usr/local` | Каталог установки `libgost.so` и утилит |
| `TESTS` | `ON` | Собирать тесты |
| `RUN_TESTS` | `ON` | Запускать тесты в ходе сборки |
| `APPS` | `OFF` | Собирать утилиты `gostsum` и `gost12sum` |
| `GOST_LEGACY_TLS` | `ON` | Включить легаси-набор TLS 1.2 `GOST2001-GOST89-GOST89` |
| `WERROR` | `ON` | Считать предупреждения компилятора ошибками |
| `ASAN` | `OFF` | Собирать с AddressSanitizer (Perl-тесты пропускаются) |

`GOST_LEGACY_TLS` оставлен для совместимости со старыми системами, как в
gost-engine. Набор использует ключи ГОСТ Р 34.10-2001 и ГОСТ 28147-89; его
статус описан в разделе 11 [FEATURES.ru.md](FEATURES.ru.md).

`WERROR=OFF` пригодится при сборке компилятором новее того, с которым код
проверялся: новое предупреждение тогда не остановит сборку.

## Установка

Linux:

```sh
sudo cmake --install build
```

Windows (MSVC):

```bat
cmake --install build --config Release
```

Windows, кросс-сборка в Linux (MinGW-w64):

```sh
cmake --install build-mingw64
```

| Файл | Куда устанавливается |
|---|---|
| `gost.so` (в Windows — `gost.dll`, с MSVC ещё `gost.pdb`), модуль провайдера | `OPENSSL_MODULES_DIR`; по умолчанию это `MODULESDIR` того OpenSSL, который нашёл CMake, например `/opt/openssl-gost/lib64/ossl-modules` |
| `libgost.so` (в виде библиотеки; с MinGW — `libgost.dll`, с MSVC не собирается) | `<prefix>/lib` (или `lib64`, в зависимости от системы), где `<prefix>` — `CMAKE_INSTALL_PREFIX`; `libgost.dll` — в `<prefix>/bin`, её библиотека импорта `libgost.dll.a` — в `<prefix>/lib` |
| `gostsum`, `gost12sum` и их man-страницы | `<prefix>/bin`, `<prefix>/share/man/man1` (только с `-DAPPS=ON`) |

Модуль устанавливается в собственный `MODULESDIR` OpenSSL, поэтому OpenSSL
находит его по имени без дополнительных настроек. Если установить модуль в
другое место, укажите его каталог в переменной окружения `OPENSSL_MODULES`.

Если OpenSSL установлен в домашний каталог, передайте тот же каталог в
`-DCMAKE_INSTALL_PREFIX` (например,
`-DCMAKE_INSTALL_PREFIX=$HOME/opt/openssl-gost`), чтобы `libgost.so` не
устанавливалась в `/usr/local`, и запускайте `cmake --install build` без
`sudo`.

### Перенос кросс-сборки MinGW-w64 в Windows

Скопируйте каталог `$PREFIX` целиком на машину с Windows, например в
`C:\openssl-gost`. Пути, зашитые в OpenSSL при сборке, относятся к
Linux-машине, поэтому в Windows укажите их через переменные окружения:

```bat
set PATH=C:\openssl-gost\bin;%PATH%
set OPENSSL_MODULES=C:\openssl-gost\lib\ossl-modules
set OPENSSL_CONF=C:\openssl-gost\ssl\openssl.cnf
```

Проверьте, от каких DLL зависят собранные файлы:

```sh
x86_64-w64-mingw32-objdump -p $PREFIX/lib/ossl-modules/gost.dll | grep 'DLL Name'
```

Если в списке есть библиотеки среды выполнения MinGW (например,
`libwinpthread-1.dll` или `libgcc_s_seh-1.dll`), скопируйте их из
тулчейна MinGW-w64 в `C:\openssl-gost\bin`.

## Подключение провайдера

Подключить провайдер можно тремя способами.

**В командной строке**, для одной команды:

```sh
openssl <команда> -provider default -provider gost ...
```

Если указан `-provider`, OpenSSL загружает только перечисленные
провайдеры, поэтому добавляйте и `default`, если команде нужны не только
алгоритмы ГОСТ.

**В `openssl.cnf`**, для всех программ, работающих с этим OpenSSL. Файл
лежит в `$PREFIX/ssl/openssl.cnf` (см. `openssl version -d`). В начале
файла должна быть строка `openssl_conf`, и нужно добавить секции
провайдеров:

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
gost = gost_sect

[default_sect]
activate = 1

[gost_sect]
activate = 1
```

В стандартном `openssl.cnf` уже есть `openssl_conf` и секции
`[openssl_init]` и `[provider_sect]` с провайдером `default`. Добавьте
строку `gost` в `[provider_sect]` и секцию `[gost_sect]`, а в
`[default_sect]` раскомментируйте `activate = 1`. Когда в
`[provider_sect]` провайдеры перечислены явно, `default` уже не
загружается неявно.

**В отдельном файле конфигурации**, чтобы включить провайдер только для
выбранных программ:

```sh
export OPENSSL_CONF=/path/to/gost.cnf
```

В Windows: `set OPENSSL_CONF=C:\path\to\gost.cnf`. Минимальный пример
такого файла — [`tests/provider.cnf`](tests/provider.cnf).

## Проверка установки

```sh
openssl list -providers -verbose
```

В выводе должен быть провайдер `gost` со статусом `active`, его версия и
версия OpenSSL, под которую он собран. Затем проверьте алгоритмы:

```sh
openssl list -digest-algorithms -provider gost
openssl list -cipher-algorithms -provider gost
openssl list -signature-algorithms -provider gost
```

## Примеры использования

В примерах предполагается, что провайдер подключён в `openssl.cnf`.

Хэширование «Стрибогом»:

```sh
openssl dgst -md_gost12_256 file.txt
openssl dgst -md_gost12_512 file.txt
```

Ключ ГОСТ Р 34.10-2012 и самоподписанный сертификат:

```sh
openssl genpkey -algorithm gost2012_256 -pkeyopt paramset:A -out key.pem
openssl req -new -x509 -key key.pem -md_gost12_256 \
    -subj "/CN=Test" -days 365 -out cert.pem
```

Подпись файла и её проверка:

```sh
openssl pkey -in key.pem -pubout -out pub.pem
openssl dgst -md_gost12_256 -sign key.pem -out file.sig file.txt
openssl dgst -md_gost12_256 -verify pub.pem -signature file.sig file.txt
```

Сервер и клиент TLS 1.3 с криптонабором ГОСТ:

```sh
openssl s_server -cert cert.pem -key key.pem -tls1_3 \
    -ciphersuites TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
openssl s_client -connect localhost:4433 -tls1_3 \
    -ciphersuites TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
```

Все криптонаборы TLS 1.2 и 1.3, группы и схемы подписи перечислены в
разделе 7 [FEATURES.ru.md](FEATURES.ru.md).

## Утилиты gostsum и gost12sum

С `-DAPPS=ON` собираются `gostsum` (ГОСТ Р 34.11-94) и `gost12sum`
(ГОСТ Р 34.11-2012) — утилиты контрольных сумм в духе `sha256sum`. Они
самодостаточны и не требуют OpenSSL, поэтому их можно собрать отдельно:

```sh
cmake -S apps -B build-apps
cmake --build build-apps
```
