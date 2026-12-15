/*
 * The MIT License (MIT)
 * <p/>
 * Copyright (c) 2017 Bertrand Martel
 * <p/>
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * <p/>
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 * <p/>
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package fr.bmartel.aram;

import fr.bmartel.aram.util.TestUtils;
import javacard.framework.ISO7816;
import org.junit.Before;
import org.junit.Test;

import javax.smartcardio.CardException;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import java.util.List;

import static org.junit.Assert.*;

/**
 * Testing ARAM applet.
 *
 * @author Bertrand Martel
 */
public class AramTest extends JavaCardTest {

    private void sendGetAll(byte[] data, int expectedSw, byte[] expectedResponse) throws CardException {
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_GET_ALL, data, expectedSw, expectedResponse);
    }

    private void sendGetNext(byte[] data, int expectedSw, byte[] expectedResponse) throws CardException {
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_GET_NEXT, data, expectedSw, expectedResponse);
    }

    private ResponseAPDU sendGetRefreshTag(byte[] data, int expectedSw) throws CardException {
        return TestUtils.sendCmdBatch(this, AramConstTest.CMD_GET_REFRESH_TAG, data, expectedSw);
    }

    private void deleteAllRules() throws CardException {
        List<byte[]> rules = TestUtils.readAllRules(this, AramConstTest.CMD_GET_ALL, AramConstTest.CMD_GET_NEXT);
        for (byte[] rule : rules) {
            deleteData(rule);
        }
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }


    @Before
    public void initTest() throws NoSuchFieldException, IllegalAccessException, CardException {
        TestSuite.setup();
        deleteAllRules();
    }

    @Test
    public void wrongClass() throws CardException {
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_WRONG_CLA, new byte[]{}, ISO7816.SW_CLA_NOT_SUPPORTED, new byte[]{});
    }

    @Test
    public void wrongInstruction() throws CardException {
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_WRONG_INS, new byte[]{}, ISO7816.SW_INS_NOT_SUPPORTED, new byte[]{});
    }

    @Test
    public void wrongP1P2GetData() throws CardException {
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_WRONG_P1P2_GET_DATA, new byte[]{}, ISO7816.SW_INCORRECT_P1P2, new byte[]{});
    }

    @Test
    public void getAllEmptyTest() throws CardException {
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void wrongP1P2StoreData() throws CardException {
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_WRONG_P1P2_STORE_DATA, new byte[]{}, ISO7816.SW_INCORRECT_P1P2, new byte[]{});
    }

    @Test
    public void storeDataWrongStore() throws CardException {
        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) AramConstTest.CMD_STORE_DATA_INVALID_CMD_STORE.length},
                        AramConstTest.CMD_STORE_DATA_INVALID_CMD_STORE),
                new byte[]{},
                ISO7816.SW_WRONG_DATA,
                new byte[]{});
    }

    @Test
    public void storeDataWrongRefArDo() throws CardException {
        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) AramConstTest.CMD_STORE_DATA_INVALID_REFARDO.length},
                        AramConstTest.CMD_STORE_DATA_INVALID_REFARDO),
                new byte[]{},
                ISO7816.SW_WRONG_DATA,
                new byte[]{});
    }

    @Test
    public void storeDataWrongRefDo() throws CardException {
        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) AramConstTest.CMD_STORE_DATA_INVALID_REFDO.length},
                        AramConstTest.CMD_STORE_DATA_INVALID_REFDO),
                new byte[]{},
                ISO7816.SW_WRONG_DATA,
                new byte[]{});
    }

    @Test
    public void storeDataWrongAidRefDo() throws CardException {
        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) AramConstTest.CMD_STORE_DATA_INVALID_AIDREFDO.length},
                        AramConstTest.CMD_STORE_DATA_INVALID_AIDREFDO),
                new byte[]{},
                ISO7816.SW_WRONG_DATA,
                new byte[]{});
    }

    @Test
    public void storeDataWrongHashRefDo() throws CardException {
        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) AramConstTest.CMD_STORE_DATA_INVALID_HASHREFDO.length},
                        AramConstTest.CMD_STORE_DATA_INVALID_HASHREFDO),
                new byte[]{},
                ISO7816.SW_WRONG_DATA,
                new byte[]{});
    }

    @Test
    public void storeDataWrongArDo() throws CardException {
        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) AramConstTest.CMD_STORE_DATA_INVALID_ARDO.length},
                        AramConstTest.CMD_STORE_DATA_INVALID_ARDO),
                new byte[]{},
                ISO7816.SW_WRONG_DATA,
                new byte[]{});
    }

    private void storeData(byte[] refArDo) throws CardException {

        byte[] request = TestUtils.tlv(0xF0, refArDo);

        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) request.length},
                        request),
                new byte[]{},
                0x9000,
                new byte[]{});
    }

    private void updateRefreshTag() throws CardException {

        byte[] request = new byte[]{
                //F0 = Command-Store-AR-DO
                (byte) 0xF2, (byte) 0
        };

        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) request.length},
                        request),
                new byte[]{},
                0x9000,
                new byte[]{});
    }

    private ResponseAPDU getSpecific(byte[] refDo, byte[] expected) throws CardException {
        return TestUtils.sendCmdBatch(this, AramConstTest.CMD_GET_SPECIFIC, refDo, 0x9000, expected);
    }

    private ResponseAPDU sendStore(byte[] commandData, int expectedSw) throws CardException {
        return TestUtils.sendCmdBatch(this, AramConstTest.CMD_STORE_HEADER, commandData, expectedSw, new byte[]{});
    }

    private byte[] getRefreshTag() throws CardException {
        return sendGetRefreshTag(new byte[]{}, 0x9000).getData();
    }

    /**
     * Build a REF-AR-DO from aid, hash and AR-DO value.
     */
    private static byte[] refArDo(byte[] aid, byte[] hash, byte[] arDoValue) {
        return TestUtils.tlv(0xE2,
                TestUtils.tlv(0xE1, TestUtils.tlv(0x4F, aid), TestUtils.tlv(0xC1, hash)),
                TestUtils.tlv(0xE3, arDoValue));
    }

    private static byte[] hash(int seed, int length) {
        byte[] hash = new byte[length];
        for (int i = 0; i < length; i++) {
            hash[i] = (byte) (seed + i);
        }
        return hash;
    }

    /**
     * APDU-AR-DO with n APDU filters (8 bytes each).
     */
    private static byte[] apduFilters(int n) {
        byte[] filters = new byte[n * 8];
        for (int i = 0; i < filters.length; i++) {
            filters[i] = (byte) i;
        }
        return TestUtils.tlv(0xD0, filters);
    }

    private void deleteData(byte[] refArDo) throws CardException {

        byte[] request = TestUtils.tlv(0xF1, refArDo);

        TestUtils.sendCmdBatch(this,
                TestUtils.concatByteArray(AramConstTest.CMD_STORE_HEADER,
                        new byte[]{(byte) request.length},
                        request),
                new byte[]{},
                0x9000,
                new byte[]{});
    }

    @Test
    public void storeDataValid() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
    }

    @Test
    public void storeDataMultiple() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO1);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO1, AramConstTest.VALID_REF_AR_DO)));
    }

    @Test
    public void storeDataMultipleNextLength2() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO1);
        storeData(AramConstTest.VALID_REF_AR_DO2);
        storeData(AramConstTest.VALID_REF_AR_DO3);
        storeData(AramConstTest.VALID_REF_AR_DO4);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO4, AramConstTest.VALID_REF_AR_DO3, AramConstTest.VALID_REF_AR_DO2, AramConstTest.VALID_REF_AR_DO1, AramConstTest.VALID_REF_AR_DO)));
    }

    @Test
    public void storeDataMultipleNextLength3() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO1);
        storeData(AramConstTest.VALID_REF_AR_DO2);
        storeData(AramConstTest.VALID_REF_AR_DO3);
        storeData(AramConstTest.VALID_REF_AR_DO4);
        storeData(AramConstTest.VALID_REF_AR_DO5);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO5, AramConstTest.VALID_REF_AR_DO4, AramConstTest.VALID_REF_AR_DO3, AramConstTest.VALID_REF_AR_DO2, AramConstTest.VALID_REF_AR_DO1, AramConstTest.VALID_REF_AR_DO)));
    }

    @Test
    public void storeDataMultipleNextLength1next() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO1);
        storeData(AramConstTest.VALID_REF_AR_DO2);
        storeData(AramConstTest.VALID_REF_AR_DO3);
        storeData(AramConstTest.VALID_REF_AR_DO4);
        storeData(AramConstTest.VALID_REF_AR_DO5);
        storeData(AramConstTest.VALID_REF_AR_DO6);
        storeData(AramConstTest.VALID_REF_AR_DO7);

        byte[] expectedData = TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO7, AramConstTest.VALID_REF_AR_DO6, AramConstTest.VALID_REF_AR_DO5, AramConstTest.VALID_REF_AR_DO4, AramConstTest.VALID_REF_AR_DO3, AramConstTest.VALID_REF_AR_DO2, AramConstTest.VALID_REF_AR_DO1, AramConstTest.VALID_REF_AR_DO);

        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, expectedData));
        sendGetNext(new byte[]{}, 0x9000, TestUtils.checkList(1, expectedData));
        sendGetNext(new byte[]{}, 0x6A88, new byte[]{});
    }

    @Test
    public void storeDataMultipleNextLength2next() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO1);
        storeData(AramConstTest.VALID_REF_AR_DO2);
        storeData(AramConstTest.VALID_REF_AR_DO3);
        storeData(AramConstTest.VALID_REF_AR_DO4);
        storeData(AramConstTest.VALID_REF_AR_DO5);
        storeData(AramConstTest.VALID_REF_AR_DO6);
        storeData(AramConstTest.VALID_REF_AR_DO7);
        storeData(AramConstTest.VALID_REF_AR_DO8);
        storeData(AramConstTest.VALID_REF_AR_DO9);
        storeData(AramConstTest.VALID_REF_AR_DO10);

        byte[] expectedData = TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO10, AramConstTest.VALID_REF_AR_DO9, AramConstTest.VALID_REF_AR_DO8, AramConstTest.VALID_REF_AR_DO7, AramConstTest.VALID_REF_AR_DO6, AramConstTest.VALID_REF_AR_DO5, AramConstTest.VALID_REF_AR_DO4, AramConstTest.VALID_REF_AR_DO3, AramConstTest.VALID_REF_AR_DO2, AramConstTest.VALID_REF_AR_DO1, AramConstTest.VALID_REF_AR_DO);

        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, expectedData));
        sendGetNext(new byte[]{}, 0x9000, TestUtils.checkList(1, expectedData));
        sendGetNext(new byte[]{}, 0x9000, TestUtils.checkList(2, expectedData));
        sendGetNext(new byte[]{}, 0x6A88, new byte[]{});
    }

    @Test
    public void nextDataNotFound() throws CardException {
        sendGetNext(new byte[]{}, 0x6A88, new byte[]{});
    }

    @Test
    public void nextDataSingleNextLengthRequest() throws CardException, IllegalAccessException, NoSuchFieldException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO1);
        storeData(AramConstTest.VALID_REF_AR_DO2);
        storeData(AramConstTest.VALID_REF_AR_DO3);
        storeData(AramConstTest.VALID_REF_AR_DO4);
        storeData(AramConstTest.VALID_REF_AR_DO5);

        byte[] expectedData = TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO5, AramConstTest.VALID_REF_AR_DO4, AramConstTest.VALID_REF_AR_DO3, AramConstTest.VALID_REF_AR_DO2, AramConstTest.VALID_REF_AR_DO1, AramConstTest.VALID_REF_AR_DO);

        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, expectedData));
        sendGetNext(new byte[]{}, 0x9000, TestUtils.checkList(1, expectedData));
        sendGetNext(new byte[]{}, 0x6A88, new byte[]{});
    }

    @Test
    public void deleteAll() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO_CLONE);
        deleteData(new byte[]{});
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void deleteByAid() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
        deleteData(AramConstTest.AID_REF_DO);
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void deleteMultipleSameAid() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        storeData(AramConstTest.VALID_REF_AR_DO_CLONE);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, TestUtils.concatByteArray(AramConstTest.VALID_REF_AR_DO_CLONE, AramConstTest.VALID_REF_AR_DO)));
        deleteData(AramConstTest.AID_REF_DO);
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void deleteByAidHash() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
        deleteData(AramConstTest.REF_DO);
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void deleteByAidHashRule() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
        deleteData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void deleteByAidHashRuleEmpty() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
        deleteData(AramConstTest.VALID_REF_AR_DO_EMPTY);
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void refreshTag() throws CardException {
        byte[] req1 = sendGetRefreshTag(new byte[]{}, 0x9000).getData();
        assertEquals(11, req1.length);
        assertArrayEquals(new byte[]{(byte) 0xDF,0x20}, new byte[]{req1[0],req1[1]});
        assertEquals(8, req1[2]);
        byte[] req2 = sendGetRefreshTag(new byte[]{}, 0x9000).getData();
        assertArrayEquals(req1, req2);
        updateRefreshTag();
        byte[] req3 = sendGetRefreshTag(new byte[]{}, 0x9000).getData();
        assertNotEquals(req3, req2);
    }

    @Test
    public void getSpecificArDo() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
        // Response-ARAM-AR-DO = FF50 L AR-DO (here E3 03 D0 01 01)
        getSpecific(AramConstTest.REF_DO, new byte[]{(byte) 0xFF, (byte) 0x50, 0x05, (byte) 0xE3, 0x03, (byte) 0xD0, 0x01, 0x01});
    }

    @Test
    public void getSpecificNotFound() throws CardException {
        getSpecific(AramConstTest.REF_DO, new byte[]{(byte) 0xFF, (byte) 0x50, 0x00});
    }

    @Test
    public void getSpecificWrongFormat() throws CardException {
        // legacy non standard format (length byte before REF-DO) is rejected
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_GET_SPECIFIC,
                TestUtils.concatByteArray(new byte[]{(byte) AramConstTest.REF_DO.length}, AramConstTest.REF_DO),
                ISO7816.SW_WRONG_DATA, new byte[]{});
    }

    @Test
    public void storeConflictingRule() throws CardException {
        storeData(AramConstTest.VALID_REF_AR_DO);
        // same REF-DO, different AR-DO
        byte[] conflicting = AramConstTest.VALID_REF_AR_DO.clone();
        conflicting[conflicting.length - 1] = 0x00;
        sendStore(TestUtils.tlv(0xF0, conflicting), 0x6A89);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, AramConstTest.VALID_REF_AR_DO));
    }

    @Test
    public void refreshTagChangesOnRuleUpdate() throws CardException {
        byte[] tag1 = getRefreshTag();
        storeData(AramConstTest.VALID_REF_AR_DO);
        byte[] tag2 = getRefreshTag();
        assertFalse(java.util.Arrays.equals(tag1, tag2));
        deleteData(AramConstTest.REF_DO);
        byte[] tag3 = getRefreshTag();
        assertFalse(java.util.Arrays.equals(tag2, tag3));
    }

    @Test
    public void storeSha256Hash() throws CardException {
        byte[] rule = refArDo(AramConstTest.AID, hash(0x40, 32), new byte[]{(byte) 0xD0, 0x01, 0x01});
        storeData(rule);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, rule));
    }

    @Test
    public void storeWildcards() throws CardException {
        // empty AID-REF-DO and empty Hash-REF-DO : rule for all applets / all device applications
        byte[] rule = refArDo(new byte[0], new byte[0], new byte[]{(byte) 0xD0, 0x01, 0x01, (byte) 0xD1, 0x01, 0x01});
        storeData(rule);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, rule));
        getSpecific(TestUtils.tlv(0xE1, TestUtils.tlv(0x4F, new byte[0]), TestUtils.tlv(0xC1, new byte[0])),
                TestUtils.concatByteArray(new byte[]{(byte) 0xFF, 0x50, 0x08}, TestUtils.tlv(0xE3, new byte[]{(byte) 0xD0, 0x01, 0x01, (byte) 0xD1, 0x01, 0x01})));
    }

    @Test
    public void storeInvalidHashLength() throws CardException {
        sendStore(TestUtils.tlv(0xF0, refArDo(AramConstTest.AID, hash(0, 21), new byte[]{(byte) 0xD0, 0x01, 0x01})), ISO7816.SW_WRONG_DATA);
    }

    @Test
    public void storeInvalidAidLength() throws CardException {
        sendStore(TestUtils.tlv(0xF0, refArDo(new byte[]{1, 2, 3}, hash(0, 20), new byte[]{(byte) 0xD0, 0x01, 0x01})), ISO7816.SW_WRONG_DATA);
    }

    @Test
    public void storeInvalidArDo() throws CardException {
        // empty AR-DO
        sendStore(TestUtils.tlv(0xF0, refArDo(AramConstTest.AID, hash(0, 20), new byte[0])), ISO7816.SW_WRONG_DATA);
        // APDU-AR-DO of invalid length
        sendStore(TestUtils.tlv(0xF0, refArDo(AramConstTest.AID, hash(0, 20), new byte[]{(byte) 0xD0, 0x02, 0x01, 0x01})), ISO7816.SW_WRONG_DATA);
        // NFC-AR-DO of invalid value
        sendStore(TestUtils.tlv(0xF0, refArDo(AramConstTest.AID, hash(0, 20), new byte[]{(byte) 0xD1, 0x01, 0x02})), ISO7816.SW_WRONG_DATA);
    }

    @Test
    public void storeTruncatedData() throws CardException {
        byte[] cmd = TestUtils.tlv(0xF0, AramConstTest.VALID_REF_AR_DO);
        sendStore(java.util.Arrays.copyOf(cmd, cmd.length - 3), ISO7816.SW_WRONG_DATA);
        // trailing garbage
        sendStore(TestUtils.concatByteArray(cmd, new byte[]{0x00}), ISO7816.SW_WRONG_DATA);
    }

    @Test
    public void storeLongRule() throws CardException {
        // 16 APDU filters = 128 bytes : needs BER long form lengths (81 xx) at every level
        byte[] rule = refArDo(AramConstTest.AID, hash(0, 20), apduFilters(16));
        assertEquals((byte) 0x81, rule[1]);
        storeData(rule);
        sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, rule));
        getSpecific(TestUtils.tlv(0xE1, TestUtils.tlv(0x4F, AramConstTest.AID), TestUtils.tlv(0xC1, hash(0, 20))),
                TestUtils.concatByteArray(new byte[]{(byte) 0xFF, 0x50}, TestUtils.berLength(TestUtils.tlv(0xE3, apduFilters(16)).length), TestUtils.tlv(0xE3, apduFilters(16))));
        deleteData(rule);
        sendGetAll(new byte[]{}, 0x9000, AramConstTest.GET_DATA_EMPTY_RESPONSE);
    }

    @Test
    public void getAllAllSizes() throws CardException {
        // check GET ALL / GET NEXT for total lengths around every encoding / chunk boundary
        int[] filterCounts = new int[]{1, 2, 3, 5, 8, 10, 12, 14, 16, 17, 18, 19, 20};
        java.util.List<byte[]> stored = new java.util.ArrayList<byte[]>();
        for (int round = 0; round < 3; round++) {
            for (int n : filterCounts) {
                byte[] rule = refArDo(AramConstTest.AID, hash(round * 64 + n, 20), apduFilters(n));
                storeData(rule);
                stored.add(0, rule);
                byte[] expected = TestUtils.concatByteArray(stored.toArray(new byte[0][]));
                int chunks = TestUtils.chunkCount(expected);
                sendGetAll(new byte[]{}, 0x9000, TestUtils.checkList(0, expected));
                for (int i = 1; i < chunks; i++) {
                    sendGetNext(new byte[]{}, 0x9000, TestUtils.checkList(i, expected));
                }
                sendGetNext(new byte[]{}, 0x6A88, new byte[]{});
            }
        }
        java.util.List<byte[]> read = TestUtils.readAllRules(this, AramConstTest.CMD_GET_ALL, AramConstTest.CMD_GET_NEXT);
        assertEquals(stored.size(), read.size());
        for (int i = 0; i < read.size(); i++) {
            assertArrayEquals(stored.get(i), read.get(i));
        }
    }

    @Test
    public void getNextInvalidatedByUpdate() throws CardException {
        for (int n = 1; n <= 8; n++) {
            storeData(refArDo(AramConstTest.AID, hash(n, 20), apduFilters(4)));
        }
        TestUtils.sendCmdBatch(this, AramConstTest.CMD_GET_ALL, new byte[]{}, 0x9000);
        storeData(refArDo(AramConstTest.AID, hash(100, 20), apduFilters(1)));
        sendGetNext(new byte[]{}, 0x6A88, new byte[]{});
    }

    @Test
    public void deleteNotFound() throws CardException {
        sendStore(TestUtils.tlv(0xF1, AramConstTest.AID_REF_DO), 0x6A88);
        sendStore(TestUtils.tlv(0xF1, AramConstTest.REF_DO), 0x6A88);
        sendStore(TestUtils.tlv(0xF1, AramConstTest.VALID_REF_AR_DO), 0x6A88);
    }
}
