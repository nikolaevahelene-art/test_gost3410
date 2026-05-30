"""
Тесты для ГОСТ Р 34.10-2012 — воспроизводят раздел 4 отчёта.

Тест 1 — базовая точка G лежит на кривой
Тест 2 — порядок базовой точки: q * G = O
Тест 3 — открытый ключ Q = d * G совпадает с RFC 7091
Тест 4 — r и s совпадают с контрольными значениями RFC 7091
Тест 5 — верификация контрольной подписи (R == r)
Тест 6 — сквозной тест: genkey → sign → verify
"""

import sys
import os

from gost3410_2012 import (
    P, A, B, Q_ORD, G, INF,
    is_on_curve, scalar_mult, point_add,
    _inv_mod, _hash_bytes,
    sign_bytes, verify_bytes,
    generate_keypair,
)

# ==============================================================================
# Контрольные значения из RFC 7091
# ==============================================================================

RFC_D = 0x7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28

RFC_QX = 0x7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B
RFC_QY = 0x26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA

RFC_MESSAGE = bytes([0x24, 0x20, 0x24])

RFC_K = 0x77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3

# Контрольное значение хэша e из RFC 7091 (раздел 7).
# В RFC 7091 значение e задано напрямую как 256-битное число, а не
# вычисляется через Стрибог от короткого сообщения, поэтому в тестах 4 и 5
# используется именно оно — это математически корректно по RFC.
RFC_E = 0x2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5

RFC_R = 0x41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493
RFC_S = 0x01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40

# ==============================================================================
# Вспомогательные функции вывода
# ==============================================================================

def header(title: str):
    print("=" * 60)
    print(f" {title}")
    print("=" * 60)


def result(ok: bool, msg_ok: str, msg_fail: str):
    if ok:
        print(f"PASSED: {msg_ok}")
    else:
        print(f"FAILED: {msg_fail}")
    return ok

# ==============================================================================
# ТЕСТ 1 — Базовая точка G лежит на кривой
# ==============================================================================

def test_1_G_on_curve() -> bool:
    header("Тест 1: Проверка базовой точки G на кривой")

    x, y = G
    lhs = pow(y, 2, P)
    rhs = (pow(x, 3, P) + A * x + B) % P

    print(f"y² mod p      = {hex(lhs)}")
    print(f"x³+ax+b mod p = {hex(rhs)}")

    ok = (lhs == rhs)
    return result(ok,
                  "Базовая точка лежит на кривой",
                  "Базовая точка НЕ лежит на кривой!")


# ==============================================================================
# ТЕСТ 2 — Порядок базовой точки: q * G = O
# ==============================================================================

def test_2_order_of_G() -> bool:
    header("Тест 2: q * G = O (точка порядка q)")

    qG = scalar_mult(Q_ORD, G)
    ok = (qG is INF)
    return result(ok,
                  "q * G = O",
                  f"q * G = {qG} (не совпало с O!)")


# ==============================================================================
# ТЕСТ 3 — Открытый ключ Q = d * G совпадает с RFC 7091
# ==============================================================================

def test_3_public_key() -> bool:
    header("Тест 3: Верификация ключа Q = d * G (из RFC 7091)")

    Q_computed = scalar_mult(RFC_D, G)
    Qx, Qy = Q_computed

    print(f"Qx = {hex(Qx)}")
    print(f"Qy = {hex(Qy)}")

    ok = (Qx == RFC_QX and Qy == RFC_QY)
    return result(ok,
                  "Q = d * G совпадает с RFC 7091",
                  "Q НЕ совпадает с RFC 7091!")


# ==============================================================================
# ТЕСТ 4 — Проверка алгоритма формирования подписи (RFC 7091)
# ==============================================================================

def test_4_sign_rfc_vectors() -> bool:
    header("Тест 4: Проверка алгоритма формирования подписи (RFC 7091)")

    # RFC 7091 задаёт e напрямую (контрольное значение хэша)
    e = RFC_E

    d = RFC_D
    k = RFC_K

    C = scalar_mult(k, G)
    r = C[0] % Q_ORD
    s = (r * d + k * e) % Q_ORD

    print(f"r = {hex(r)}")
    print(f"s = {hex(s)}")

    ok_r = (r == RFC_R)
    ok_s = (s == RFC_S)

    if not ok_r:
        print(f"Ожидалось r = {hex(RFC_R)}")
    if not ok_s:
        print(f"Ожидалось s = {hex(RFC_S)}")

    ok = ok_r and ok_s
    return result(ok,
                  "r и s совпадают с RFC 7091",
                  "r или s НЕ совпадают с RFC 7091!")


# ==============================================================================
# ТЕСТ 5 — Верификация контрольной подписи (R == r)
# ==============================================================================

def test_5_verify_rfc_signature() -> bool:
    header("Тест 5: Проверка алгоритма верификации (RFC 7091)")

    Q_pt = (RFC_QX, RFC_QY)
    r = RFC_R
    s = RFC_S
    # RFC 7091 задаёт e напрямую (контрольное значение хэша)
    e = RFC_E

    v  = _inv_mod(e, Q_ORD)
    z1 = (s * v) % Q_ORD
    z2 = (-r * v) % Q_ORD
    C  = point_add(scalar_mult(z1, G), scalar_mult(z2, Q_pt))
    R  = C[0] % Q_ORD

    print(f"R = {hex(R)}")
    print(f"r = {hex(r)}")

    ok = (R == r)
    return result(ok,
                  "R == r — подпись принята",
                  "R != r — подпись отклонена!")


# ==============================================================================
# ТЕСТ 6 — Сквозной тест: genkey → sign → verify
# ==============================================================================

def test_6_end_to_end() -> bool:
    header("Тест 6: Сквозной тест (genkey → sign → verify)")

    test_data = b"Hello, GOST R 34.10-2012! This is a test document."
    tampered  = b"Hello, GOST R 34.10-2012! This is a TAMPERED document."

    # Генерация ключевой пары
    d, Q_pt = generate_keypair()
    assert is_on_curve(Q_pt), "Сгенерированный Q не лежит на кривой"

    # Подписание
    r, s = sign_bytes(test_data, d)

    # Верификация подлинных данных
    ok_valid = verify_bytes(test_data, Q_pt, r, s)

    # Верификация изменённых данных (должна вернуть False)
    ok_tampered = verify_bytes(tampered, Q_pt, r, s)

    print(f"Верификация подлинных данных:  {'ВЕРНА'   if ok_valid    else 'НЕВЕРНА'}")
    print(f"Верификация изменённых данных: {'ВЕРНА'   if ok_tampered else 'НЕВЕРНА'} "
          f"(ожидается НЕВЕРНА)")

    ok = ok_valid and (not ok_tampered)
    return result(ok,
                  "Сквозной тест успешен",
                  "Сквозной тест ПРОВАЛЕН!")


# ==============================================================================
# Запуск всех тестов
# ==============================================================================

def run_all_tests():
    tests = [
        test_1_G_on_curve,
        test_2_order_of_G,
        test_3_public_key,
        test_4_sign_rfc_vectors,
        test_5_verify_rfc_signature,
        test_6_end_to_end,
    ]

    results = []
    for t in tests:
        try:
            ok = t()
        except Exception as ex:
            print(f"ERROR: {ex}")
            ok = False
        results.append(ok)
        print()

    print("=" * 60)
    if all(results):
        print(" ВСЕ ТЕСТЫ ПРОШЛИ УСПЕШНО")
    else:
        failed = [i + 1 for i, ok in enumerate(results) if not ok]
        print(f" ПРОВАЛЕНЫ ТЕСТЫ: {failed}")
    print("=" * 60)

    return all(results)


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
