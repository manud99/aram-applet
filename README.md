# ARAM Applet

[![Build Status](https://travis-ci.org/bertrandmartel/aram-applet.svg?branch=master)](https://travis-ci.org/bertrandmartel/aram-applet)
[![Coverage Status](https://coveralls.io/repos/github/bertrandmartel/aram-applet/badge.svg?branch=master)](https://coveralls.io/github/bertrandmartel/aram-applet?branch=master)

JavaCard (2.2.1 to 3.2.0) implementation of Global Platform Access Rule Application Master (ARA-M) applet from [Secure Element Access Control v1.0 specification](https://globalplatform.org/specificationscard.asp).

## What is this ?

ARA-M is an application (typically present on a SIM card) which manage access rules that are enforced by an Access Control Enforcer (typically present on [Android device](https://github.com/seek-for-android/pool/wiki)).
The enforcer makes sure the rules from the ARAM are enforced. An access rule is composed of :
* an AID
* a certificate hash (sha1 of client application cert)
* a set of rules

The Access Control enforcer will allow/deny a client application (for example an Android app) to send APDU to a SE applet based on these rules

More information : [seek-for-android Access Control wiki](https://github.com/seek-for-android/pool/wiki/AccessControlIntroduction)

## Features

### Get Data

- [x] get all
- [x] get specific REF-DO
- [x] get refresh tag
- [x] get next

### Store Data

- [x] store REF-AR-DO
- [x] delete AID-REF-DO
- [x] delete REF-DO
- [x] delete REF-AR-DO
- [x] update refresh tag

### Note

* command and response formats follow GlobalPlatform Secure Element Access Control v1.0 (BER-TLV, lengths up to `81 xx`)
* store data can be accessed via install for personalization or via raw apdu STORE DATA (single block, `P1P2 = 9000`)
* **raw STORE DATA is accepted without secure messaging** : anybody who can select the applet can change the rules. This is fine for a prototype, not for production
* storing a rule for an already existing REF-DO (AID + hash) is rejected with `6A89`
* the refresh tag is renewed on every rule modification (and on `F2` Command-UpdateRefreshTag-DO)
* AID-REF-DO : empty (all applets) or 5 to 16 bytes. Hash-REF-DO : empty (all device applications), 20 (SHA-1) or 32 (SHA-256) bytes
* AR-DO : up to 163 bytes (e.g. APDU-AR-DO with 20 APDU filters). APDU-AR-DO and NFC-AR-DO lengths/values are checked, other tags are stored as is
* GET DATA [Specific] takes a REF-DO and returns `FF50 L AR-DO` for an exact AID + hash match, `FF50 00` otherwise
* GET DATA [All] returns the first 255 bytes of `FF40 L (REF-AR-DO)*`, the rest is read with GET DATA [Next]
* not supported : `C0` AID-REF-DO (implicitly selected application), PKG-REF-DO (SEAC 1.1), chained STORE DATA

## Setup

Requirements : a JDK 17+ to run Gradle (also used to run the Java Card 3.2.0 SDK converter). The applet itself is compiled with JDK 8 (the converters only accept Java 8 or older class files), which Gradle finds locally or downloads automatically.

```bash
git clone https://github.com/bertrandmartel/aram-applet.git
cd aram-applet
git submodule update --init
```

* build (CAP file in `aram/build/javacard/applet.cap`)

```bash
./gradlew build
```

The default target is **Java Card 3.0.4**. Select another one with `-Pjavacard=<version>` (same source code) :

| `-Pjavacard=` | SDK used | CAP imports `javacard.framework` |
|---|---|---|
| `2.2.1` | `jc221_kit` | 1.2 |
| `3.0.4` (default) | `jc320v26.1_kit` (SDK 3.2.0) with `-target 3.0.4` | 1.5 |
| `3.0.5` | `jc320v26.1_kit` with `-target 3.0.5` | 1.6 |
| `3.1.0` (or `3.1`) | `jc320v26.1_kit` with `-target 3.1.0` | 1.8 |
| `3.2.0` (or `3.2`) | `jc320v26.1_kit` with `-target 3.2.0` | 1.9 |

A CAP file only loads on cards implementing at least the targeted Java Card version.

```bash
./gradlew build -Pjavacard=3.2.0
```

* build & install with [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) (will **replace** an existing instance)

```bash
./gradlew installJavaCard
# if gp is not on the PATH :
./gradlew installJavaCard -Pgp="java -jar /path/to/gp.jar"
```

## Tests

* run simulation tests ([jcardsim](https://github.com/licel/jcardsim))

```bash
./gradlew test
```

* run tests on smartcard (first PC/SC reader with a card, the applet must be installed)

```bash
./gradlew test -DtestMode=smartcard
```

## Scripts

### Install for personalization

* list rules

```bash
gp -acr-list
```

Use [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) to send store data via the Security Domain with install comand + install for personalization :

* add rule

```bash
gp -acr-add -acr-rule 01 -app D2760001180002FF49502589C0019B18 -acr-hash 1FA8CC6CE448894C7011E23BCF56DB9BD9097432
```

* delete rule

```bash
gp -acr-delete -app D2760001180002FF49502589C0019B18 -acr-hash 1FA8CC6CE448894C7011E23BCF56DB9BD9097432
```

### Raw APDU

* list rules

```bash
./gradlew list
```

The following tasks send raw APDUs via [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro) (`-Pgp=...` works here too) :

* add rule

```bash
./gradlew store
```

or

```bash
./gradlew test --tests fr.bmartel.aram.AramTest.storeDataValid
```

* delete rule

```bash
./gradlew delete
```
or
```bash
./gradlew test --tests fr.bmartel.aram.AramTest.deleteByAid
```

## Third party files

`aram/libs/globalplatform-2_1_1` contains the GlobalPlatform 2.1.1 API stub jar and export file, taken from [AppletPlayground](https://github.com/martinpaljak/AppletPlayground/tree/master/ext/globalplatform-2_1_1).

## License

The MIT License (MIT) Copyright (c) 2017 Bertrand Martel