#!/bin/sh

echo "=== DIAGNOSTIC: Provider Loading Debug Script ==="
echo ""
echo "Environment variables:"
echo "OPENSSL_CONF=$OPENSSL_CONF"
echo "OPENSSL_MODULES=$OPENSSL_MODULES"
echo "OPENSSL_MODULES_DIR=$OPENSSL_MODULES_DIR"
echo "OPENSSL_APP=$OPENSSL_APP"
echo ""

if [ -n "$OPENSSL_MODULES" ]; then
    echo "=== Files in OPENSSL_MODULES directory ==="
    ls -la "$OPENSSL_MODULES"/ 2>/dev/null || echo "Directory not found or empty"
    echo ""
    
    if [ -f "$OPENSSL_MODULES/gost.so" ]; then
        echo "=== gost.so file found, checking symbol table ==="
        nm "$OPENSSL_MODULES/gost.so" 2>/dev/null | grep -i "OSSL_provider_init" || echo "OSSL_provider_init symbol not found in gost.so"
        echo ""
    fi
fi

if [ -n "$OPENSSL_APP" ]; then
    echo "=== OpenSSL version ==="
    "$OPENSSL_APP" version
    echo ""
    
    echo "=== Checking default OpenSSL cipher algorithms count ==="
    DEFAULT_COUNT=$("$OPENSSL_APP" list --cipher-algorithms | wc -l)
    echo "Without GOST provider: $DEFAULT_COUNT algorithms"
    echo ""
    
    echo "=== Checking for GOST in cipher algorithms (before loading from config) ==="
    GOST_COUNT=$("$OPENSSL_APP" list --cipher-algorithms | grep -i gost | wc -l)
    echo "GOST algorithms found: $GOST_COUNT"
    echo ""
    
    if [ -n "$OPENSSL_CONF" ]; then
        echo "=== Trying to load provider using OPENSSL_CONF ==="
        OPENSSL_CONF="$OPENSSL_CONF" "$OPENSSL_APP" list --cipher-algorithms | wc -l
        GOST_WITH_CONF=$( OPENSSL_CONF="$OPENSSL_CONF" "$OPENSSL_APP" list --cipher-algorithms | grep -i gost | wc -l)
        echo "GOST algorithms after loading config: $GOST_WITH_CONF"
        echo ""
    fi
fi

if [ -f "$OPENSSL_CONF" ]; then
    echo "=== Content of OPENSSL_CONF file ==="
    cat "$OPENSSL_CONF"
    echo ""
else
    echo "=== ERROR: OPENSSL_CONF file not found: $OPENSSL_CONF ==="
    echo ""
fi

echo "=== END DIAGNOSTICS ==="
