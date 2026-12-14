[English](README.md) | **Русский**

# gost-provider

Провайдер для OpenSSL, реализующий российские криптографические
алгоритмы ГОСТ: ГОСТ Р 34.10, 34.11, 34.12, 34.13 и связанные с ними
рекомендации ТК 26 и RFC, включая криптонаборы TLS 1.2/1.3, CMS и PKCS#12.

gost-provider — провайдер в чистом виде (API `OSSL_PROVIDER`), без кода
`ENGINE`. Загружается под именем `gost`. Для работы провайдера необходим
патч OpenSSL (см. каталог [`patches/`](patches/)).

## Возможности

| Область | Алгоритмы |
|---|---|
| Хэш-функции | ГОСТ Р 34.11-2012 («Стрибог» 256/512), ГОСТ Р 34.11-94 |
| Электронная подпись | ГОСТ Р 34.10-2012 (256/512 бит), ГОСТ Р 34.10-2001 |
| Блочные шифры | ГОСТ Р 34.12-2015 «Кузнечик» и «Магма» (ECB, CBC, CTR, CTR-ACPKM, MGM; у «Кузнечика» также CFB и OFB), ГОСТ 28147-89 (CFB, CNT, CBC) |
| Имитозащита | OMAC по ГОСТ Р 34.13-2015, HMAC-Стрибог, имитовставка ГОСТ 28147-89 |
| Согласование и транспорт ключей | VKO, KEG, KExp15, KDF_TREE, TLSTREE, CryptoPro Key Wrap |
| TLS 1.2 | Наборы CTR-OMAC (RFC 9189); легаси-наборы для совместимости |
| TLS 1.3 | Наборы MGM (RFC 9367) |
| CMS | SignedData, EnvelopedData (KTRI, KARI), штампы времени (RFC 3161) |
| PKCS#12 | Парольная защита и защита по схеме VKO (RFC 9337, RFC 9548) |

Полная спецификация с OID, параметрическими наборами и нормативными
документами по каждому алгоритму — в [FEATURES.ru.md](FEATURES.ru.md).

Устаревшие алгоритмы (ГОСТ 28147-89, ГОСТ Р 34.10-2001, ГОСТ Р 34.11-94)
сохранены для совместимости с существующими системами. Их нормативный
статус описан в разделе 11 [FEATURES.ru.md](FEATURES.ru.md).

## Быстрый старт

```sh
# 1. Собрать OpenSSL с патчем в отдельный каталог
V=4.1.1
git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < ../gost-provider/patches/openssl-$V.patch
./Configure shared --prefix=/opt/openssl-gost --libdir=lib64 \
    -Wl,-rpath,/opt/openssl-gost/lib64
make -j"$(nproc)" && sudo make install_sw
cd ..

# 2. Собрать, протестировать и установить провайдер
cd gost-provider
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/openssl-gost
cmake --build build          # заодно запускает тесты
sudo cmake --install build

# 3. Проверить
/opt/openssl-gost/bin/openssl list -providers -provider gost
echo hello | /opt/openssl-gost/bin/openssl dgst -provider gost -md_gost12_256
```

Параметры сборки, подключение провайдера в `openssl.cnf` и примеры
использования — в [INSTALL.ru.md](INSTALL.ru.md).

## Лицензия

Apache License 2.0, см. [LICENSE](LICENSE). Правообладатели перечислены в
[AUTHORS.md](AUTHORS.md), сторонний код — в [NOTICE](NOTICE).
