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

import javacard.framework.*;
import javacard.security.RandomData;
import org.globalplatform.Application;

/**
 * Access Rule Application Master Applet.
 * <p>
 * reference document : Global Platform Secure Element Access Control Version 1.0
 * <p>
 * Supported commands:
 * <ul>
 * <li>GET DATA [All] (FF40), [Next] (FF60), [Specific] (FF50), [Refresh tag] (DF20)</li>
 * <li>STORE DATA (raw APDU or via INSTALL [for personalization]) with Command-Store-REF-AR-DO (F0),
 * Command-Delete (F1) and Command-UpdateRefreshTag (F2)</li>
 * </ul>
 * <p>
 * Note: STORE DATA is accepted on the applet without secure messaging. This is intended for prototyping only.
 *
 * @author Bertrand Martel
 */
public class AccessRuleMaster extends Applet implements Application {

    public final static byte INS_STORE_DATA = (byte) 0xE2;
    public final static byte INS_GET_DATA = (byte) 0xCA;

    /**
     * max AID length (ISO 7816-5).
     */
    public final static short SIZE_AID = 16;
    /**
     * max hash length (SHA-1 = 20 bytes, SHA-256 = 32 bytes).
     */
    public final static short SIZE_HASH = 32;
    /**
     * max AR-DO value length : APDU-AR-DO with up to 20 APDU filters (D0 81 A0 + 20 * 8 bytes).
     */
    public final static short SIZE_RULE = (short) (3 + (20 * 8));

    public final static short SIZE_HASH_SHA1 = 20;
    public final static short SIZE_HASH_SHA256 = 32;
    public final static short SIZE_AID_MIN = 5;

    /**
     * APDU data size for GET DATA [All] / [Next].
     */
    public final static short APDU_CHUNK = (short) 255;

    /**
     * Max length of the Response-ALL-REF-AR-DO stream.
     */
    private final static short MAX_STREAM = (short) 0x7F00;

    // GET DATA P1P2
    private final static short P1P2_ALL = (short) 0xFF40;
    private final static short P1P2_SPECIFIC = (short) 0xFF50;
    private final static short P1P2_NEXT = (short) 0xFF60;
    private final static short P1P2_REFRESH_TAG = (short) 0xDF20;

    // STORE DATA command tags
    private final static byte TAG_CMD_STORE = (byte) 0xF0;
    private final static byte TAG_CMD_DELETE = (byte) 0xF1;
    private final static byte TAG_CMD_UPDATE_REFRESH_TAG = (byte) 0xF2;

    // AR-DO content tags
    private final static byte TAG_APDU_AR_DO = (byte) 0xD0;
    private final static byte TAG_NFC_AR_DO = (byte) 0xD1;

    // status words (Secure Element Access Control v1.0)
    public final static short SW_REFERENCED_DATA_NOT_FOUND = (short) 0x6A88;
    public final static short SW_CONFLICTING_RULE = (short) 0x6A89;

    // indexes in the transient "state" array
    private final static byte STATE_STREAM_LEN = 0;
    private final static byte STATE_NEXT_OFS = 1;
    private final static byte STATE_TOTAL = 2;
    private final static byte STATE_TLV_LEN = 3;
    private final static byte STATE_AID_OFS = 4;
    private final static byte STATE_AID_LEN = 5;
    private final static byte STATE_HASH_OFS = 6;
    private final static byte STATE_HASH_LEN = 7;
    private final static byte STATE_RULE_OFS = 8;
    private final static byte STATE_RULE_LEN = 9;
    private final static byte STATE_SIZE = 10;

    /**
     * the random refresh tag.
     */
    private final byte[] refreshTag;

    private final RandomData random;

    /**
     * transient state: GET ALL/NEXT streaming state + TLV parser scratch values.
     * CLEAR_ON_RESET (and not CLEAR_ON_DESELECT) so that it is also usable when processData is invoked by the
     * Security Domain while this applet is not selected.
     */
    private final short[] state;

    private AccessRuleMaster() {
        refreshTag = new byte[8];
        random = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        random.generateData(refreshTag, (short) 0, (short) 8);
        state = JCSystem.makeTransientShortArray(STATE_SIZE, JCSystem.CLEAR_ON_RESET);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new AccessRuleMaster().register();
    }

    public boolean select() {
        resetStream();
        return true;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buffer = apdu.getBuffer();

        if (!isProprietaryClass(buffer[ISO7816.OFFSET_CLA])) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        switch (buffer[ISO7816.OFFSET_INS]) {
            case INS_STORE_DATA:
                if (buffer[ISO7816.OFFSET_P1] != (byte) 0x90 || buffer[ISO7816.OFFSET_P2] != (byte) 0x00) {
                    ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                }
                short len = apdu.setIncomingAndReceive();
                if (len != (short) (buffer[ISO7816.OFFSET_LC] & 0xFF)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                processStoreData(buffer, ISO7816.OFFSET_CDATA, len);
                break;
            case INS_GET_DATA:
                processCmdGetData(apdu, buffer);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    /**
     * Proprietary class, no secure messaging, on any logical channel (0-3 : 0x80-0x83, 4-19 : 0xC0-0xCF).
     */
    private static boolean isProprietaryClass(byte cla) {
        return ((byte) (cla & (byte) 0xFC)) == (byte) 0x80 || ((byte) (cla & (byte) 0xF0)) == (byte) 0xC0;
    }

    /**
     * Process data from INSTALL [for personalization] (forwarded STORE DATA by the Security Domain).
     *
     * @param data input data
     * @param ofs  data offset
     * @param len  data length
     */
    public void processData(byte[] data, short ofs, short len) {
        processStoreData(data, ofs, len);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // GET DATA
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * process GET DATA command (p23 Secure Element Access Control Version 1.0).
     */
    private void processCmdGetData(APDU apdu, byte[] buf) {
        switch (Util.getShort(buf, ISO7816.OFFSET_P1)) {
            case P1P2_ALL:
                processGetAll(apdu, buf);
                break;
            case P1P2_SPECIFIC:
                processGetSpecific(apdu, buf);
                break;
            case P1P2_REFRESH_TAG:
                processGetRefreshTag(apdu, buf);
                break;
            case P1P2_NEXT:
                processGetNext(apdu, buf);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
    }

    /**
     * process GET DATA [All] (p23 & p25 Secure Element Access Control Version 1.0).
     * <p>
     * Response-ALL-REF-AR-DO : FF40 L (REF-AR-DO)*. If the response does not fit in one APDU, the first
     * {@link #APDU_CHUNK} bytes are returned and the rest is retrieved with GET DATA [Next].
     */
    private void processGetAll(APDU apdu, byte[] buf) {
        short total = 0;
        for (RuleEntry entry = RuleEntry.getFirst(); entry != null; entry = entry.getNext()) {
            short size = AramUtils.buildRefArDo((short) 0, (short) 0, buf, (short) 0, entry);
            if (size > (short) (MAX_STREAM - total)) {
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            }
            total += size;
        }
        state[STATE_TOTAL] = total;
        state[STATE_STREAM_LEN] = (short) (2 + berLengthSize(total) + total);
        sendChunk(apdu, buf, (short) 0);
    }

    /**
     * process GET DATA [Next] (p23 Secure Element Access Control Version 1.0).
     */
    private void processGetNext(APDU apdu, byte[] buf) {
        short start = state[STATE_NEXT_OFS];
        if (state[STATE_STREAM_LEN] == 0 || start >= state[STATE_STREAM_LEN]) {
            ISOException.throwIt(SW_REFERENCED_DATA_NOT_FOUND);
        }
        sendChunk(apdu, buf, start);
    }

    /**
     * Send the bytes [start, start + APDU_CHUNK) of the Response-ALL-REF-AR-DO stream.
     */
    private void sendChunk(APDU apdu, byte[] buf, short start) {
        short streamLen = state[STATE_STREAM_LEN];
        short end = (short) (start + APDU_CHUNK);
        if (end > streamLen || end < 0) {
            end = streamLen;
        }
        short total = state[STATE_TOTAL];

        short pos = AramUtils.putByte(start, end, buf, (short) 0, (byte) 0xFF);
        pos = AramUtils.putByte(start, end, buf, pos, (byte) 0x40);
        if (total > (short) 0xFF) {
            pos = AramUtils.putByte(start, end, buf, pos, (byte) 0x82);
            pos = AramUtils.putByte(start, end, buf, pos, (byte) (total >> 8));
            pos = AramUtils.putByte(start, end, buf, pos, (byte) total);
        } else {
            pos = AramUtils.putLength(start, end, buf, pos, total);
        }
        for (RuleEntry entry = RuleEntry.getFirst(); entry != null && pos < end; entry = entry.getNext()) {
            pos += AramUtils.buildRefArDo(start, end, buf, pos, entry);
        }

        state[STATE_NEXT_OFS] = end;
        apdu.setOutgoingAndSend((short) 0, (short) (end - start));
    }

    private static short berLengthSize(short len) {
        if (len > (short) 0xFF) {
            return 3;
        }
        return AramUtils.lengthSize(len);
    }

    private void resetStream() {
        state[STATE_STREAM_LEN] = 0;
        state[STATE_NEXT_OFS] = 0;
        state[STATE_TOTAL] = 0;
    }

    /**
     * process GET DATA [Specific] (p23 & p26 Secure Element Access Control Version 1.0).
     * <p>
     * Command data : REF-DO. Response : Response-ARAM-AR-DO = FF50 L AR-DO (FF50 00 if no rule matches).
     */
    private void processGetSpecific(APDU apdu, byte[] buf) {
        short len = apdu.setIncomingAndReceive();
        if (len != (short) (buf[ISO7816.OFFSET_LC] & 0xFF)) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short end = (short) (ISO7816.OFFSET_CDATA + len);
        short ofs = readTLV(buf, ISO7816.OFFSET_CDATA, end, AramUtils.TAG_REF_DO);
        expectEnd((short) (ofs + state[STATE_TLV_LEN]), end);
        parseRefDo(buf, ofs, end);

        RuleEntry re = RuleEntry.searchAidHash(buf,
                state[STATE_AID_OFS], state[STATE_AID_LEN],
                state[STATE_HASH_OFS], state[STATE_HASH_LEN]);

        buf[0] = (byte) 0xFF;
        buf[1] = (byte) 0x50;
        short pos;
        if (re == null) {
            buf[2] = 0;
            pos = 3;
        } else {
            short max = (short) buf.length;
            short arDoLen = AramUtils.buildArDo((short) 0, (short) 0, buf, (short) 0, re);
            pos = AramUtils.putLength((short) 0, max, buf, (short) 2, arDoLen);
            pos += AramUtils.buildArDo((short) 0, max, buf, pos, re);
        }
        apdu.setOutgoingAndSend((short) 0, pos);
    }

    /**
     * process GET DATA [Refresh tag] (p23 & p26 Secure Element Access Control Version 1.0).
     */
    private void processGetRefreshTag(APDU apdu, byte[] buf) {
        buf[0] = (byte) 0xDF;
        buf[1] = (byte) 0x20;
        buf[2] = (byte) 8;
        Util.arrayCopyNonAtomic(refreshTag, (short) 0, buf, (short) 3, (short) 8);
        apdu.setOutgoingAndSend((short) 0, (short) 11);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // STORE DATA
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * process STORE DATA command data (p36 Secure Element Access Control Version 1.0).
     *
     * @param buf buffer
     * @param ofs offset of the command data
     * @param len length of the command data
     */
    private void processStoreData(byte[] buf, short ofs, short len) {
        if (len <= 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short end = (short) (ofs + len);
        byte tag = buf[ofs];
        short valueOfs = readTLV(buf, ofs, end, tag);
        short valueEnd = (short) (valueOfs + state[STATE_TLV_LEN]);
        expectEnd(valueEnd, end);

        switch (tag) {
            case TAG_CMD_STORE:
                storeRefArDo(buf, valueOfs, valueEnd);
                break;
            case TAG_CMD_DELETE:
                delete(buf, valueOfs, valueEnd);
                break;
            case TAG_CMD_UPDATE_REFRESH_TAG:
                updateRefreshTag();
                break;
            default:
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
    }

    /**
     * Command-Store-REF-AR-DO (p36 & p38 Secure Element Access Control Version 1.0).
     * <p>
     * value : REF-AR-DO = E2 L (REF-DO AR-DO)
     */
    private void storeRefArDo(byte[] buf, short ofs, short end) {
        short refArDo = readTLV(buf, ofs, end, AramUtils.TAG_REF_AR_DO);
        short refArDoEnd = (short) (refArDo + state[STATE_TLV_LEN]);
        expectEnd(refArDoEnd, end);
        parseRefArDo(buf, refArDo, refArDoEnd);

        if (state[STATE_RULE_LEN] == 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        checkArDoContent(buf, state[STATE_RULE_OFS], (short) (state[STATE_RULE_OFS] + state[STATE_RULE_LEN]));

        if (RuleEntry.searchAidHash(buf,
                state[STATE_AID_OFS], state[STATE_AID_LEN],
                state[STATE_HASH_OFS], state[STATE_HASH_LEN]) != null) {
            ISOException.throwIt(SW_CONFLICTING_RULE);
        }

        JCSystem.beginTransaction();
        try {
            RuleEntry pe = RuleEntry.getInstance();
            pe.setAid(buf, state[STATE_AID_OFS], state[STATE_AID_LEN]);
            pe.setHash(buf, state[STATE_HASH_OFS], state[STATE_HASH_LEN]);
            pe.setRule(buf, state[STATE_RULE_OFS], state[STATE_RULE_LEN]);
        } catch (SystemException e) {
            JCSystem.abortTransaction();
            if (e.getReason() == SystemException.NO_RESOURCE) {
                ISOException.throwIt(ISO7816.SW_FILE_FULL);
            }
            throw e;
        }
        JCSystem.commitTransaction();
        rulesChanged();
    }

    /**
     * Command-Delete-AR-DO (p36 & p39 Secure Element Access Control Version 1.0).
     * <p>
     * value : empty (delete all) | AID-REF-DO | REF-DO | REF-AR-DO
     */
    private void delete(byte[] buf, short ofs, short end) {
        if (ofs == end) {
            RuleEntry.deleteAll();
            rulesChanged();
            return;
        }
        short value;
        switch (buf[ofs]) {
            case AramUtils.TAG_AID_REF_DO:
                value = readTLV(buf, ofs, end, AramUtils.TAG_AID_REF_DO);
                short aidLen = state[STATE_TLV_LEN];
                expectEnd((short) (value + aidLen), end);
                checkAidLength(aidLen);
                if (RuleEntry.searchAid(buf, value, aidLen) == null) {
                    ISOException.throwIt(SW_REFERENCED_DATA_NOT_FOUND);
                }
                RuleEntry.deleteAid(buf, value, aidLen);
                break;
            case AramUtils.TAG_REF_DO:
                value = readTLV(buf, ofs, end, AramUtils.TAG_REF_DO);
                expectEnd((short) (value + state[STATE_TLV_LEN]), end);
                parseRefDo(buf, value, end);
                if (RuleEntry.searchAidHash(buf,
                        state[STATE_AID_OFS], state[STATE_AID_LEN],
                        state[STATE_HASH_OFS], state[STATE_HASH_LEN]) == null) {
                    ISOException.throwIt(SW_REFERENCED_DATA_NOT_FOUND);
                }
                RuleEntry.deleteAidHash(buf,
                        state[STATE_AID_OFS], state[STATE_AID_LEN],
                        state[STATE_HASH_OFS], state[STATE_HASH_LEN]);
                break;
            case AramUtils.TAG_REF_AR_DO:
                value = readTLV(buf, ofs, end, AramUtils.TAG_REF_AR_DO);
                expectEnd((short) (value + state[STATE_TLV_LEN]), end);
                parseRefArDo(buf, value, end);
                if (state[STATE_RULE_LEN] == 0) {
                    // empty AR-DO : delete by REF-DO
                    if (RuleEntry.searchAidHash(buf,
                            state[STATE_AID_OFS], state[STATE_AID_LEN],
                            state[STATE_HASH_OFS], state[STATE_HASH_LEN]) == null) {
                        ISOException.throwIt(SW_REFERENCED_DATA_NOT_FOUND);
                    }
                    RuleEntry.deleteAidHash(buf,
                            state[STATE_AID_OFS], state[STATE_AID_LEN],
                            state[STATE_HASH_OFS], state[STATE_HASH_LEN]);
                } else {
                    if (RuleEntry.searchAidHashRule(buf,
                            state[STATE_AID_OFS], state[STATE_AID_LEN],
                            state[STATE_HASH_OFS], state[STATE_HASH_LEN],
                            state[STATE_RULE_OFS], state[STATE_RULE_LEN]) == null) {
                        ISOException.throwIt(SW_REFERENCED_DATA_NOT_FOUND);
                    }
                    RuleEntry.deleteAidHashRule(buf,
                            state[STATE_AID_OFS], state[STATE_AID_LEN],
                            state[STATE_HASH_OFS], state[STATE_HASH_LEN],
                            state[STATE_RULE_OFS], state[STATE_RULE_LEN]);
                }
                break;
            default:
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        rulesChanged();
    }

    /**
     * Command-UpdateRefreshTag-DO (p36 & p39 Secure Element Access Control Version 1.0).
     */
    private void updateRefreshTag() {
        random.generateData(refreshTag, (short) 0, (short) 8);
    }

    /**
     * Called after any modification of the rules : the refresh tag changes so that the Access Control Enforcer
     * reloads its rule cache, and a pending GET DATA [All]/[Next] sequence is invalidated.
     */
    private void rulesChanged() {
        updateRefreshTag();
        resetStream();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // BER-TLV parsing
    // ---------------------------------------------------------------------------------------------------------------

    /**
     * Read a BER-TLV header with a single byte tag, checking that the value fits before {@code end}.
     * Lengths are supported in short form and in the {@code 81 xx} long form.
     *
     * @return offset of the value. The value length is stored in state[STATE_TLV_LEN]
     */
    private short readTLV(byte[] buf, short ofs, short end, byte tag) {
        if (ofs >= end || buf[ofs] != tag) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        ofs++;
        if (ofs >= end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        short len = (short) (buf[ofs++] & 0xFF);
        if (len == (short) 0x81) {
            if (ofs >= end) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            len = (short) (buf[ofs++] & 0xFF);
        } else if (len > (short) 0x7F) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (len > (short) (end - ofs)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        state[STATE_TLV_LEN] = len;
        return ofs;
    }

    private static void expectEnd(short ofs, short end) {
        if (ofs != end) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
    }

    private static void checkAidLength(short len) {
        if (len != 0 && (len < SIZE_AID_MIN || len > SIZE_AID)) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
    }

    /**
     * Parse a REF-DO value : AID-REF-DO (4F) followed by Hash-REF-DO (C1).
     * Result is stored in state[STATE_AID_OFS/LEN] and state[STATE_HASH_OFS/LEN].
     */
    private void parseRefDo(byte[] buf, short ofs, short end) {
        short value = readTLV(buf, ofs, end, AramUtils.TAG_AID_REF_DO);
        short len = state[STATE_TLV_LEN];
        checkAidLength(len);
        state[STATE_AID_OFS] = value;
        state[STATE_AID_LEN] = len;

        value = readTLV(buf, (short) (value + len), end, AramUtils.TAG_HASH_REF_DO);
        len = state[STATE_TLV_LEN];
        if (len != 0 && len != SIZE_HASH_SHA1 && len != SIZE_HASH_SHA256) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        state[STATE_HASH_OFS] = value;
        state[STATE_HASH_LEN] = len;
        expectEnd((short) (value + len), end);
    }

    /**
     * Parse a REF-AR-DO value : REF-DO (E1) followed by AR-DO (E3).
     * Result is stored in state (see {@link #parseRefDo}) and state[STATE_RULE_OFS/LEN] (AR-DO value).
     */
    private void parseRefArDo(byte[] buf, short ofs, short end) {
        short value = readTLV(buf, ofs, end, AramUtils.TAG_REF_DO);
        short valueEnd = (short) (value + state[STATE_TLV_LEN]);
        parseRefDo(buf, value, valueEnd);

        value = readTLV(buf, valueEnd, end, AramUtils.TAG_AR_DO);
        short len = state[STATE_TLV_LEN];
        if (len > SIZE_RULE) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        state[STATE_RULE_OFS] = value;
        state[STATE_RULE_LEN] = len;
        expectEnd((short) (value + len), end);
    }

    /**
     * Check the content of an AR-DO : a sequence of well formed TLVs. APDU-AR-DO (D0) must be either 1 byte
     * (00 = never, 01 = always) or a list of 8 bytes APDU filters, NFC-AR-DO (D1) must be 1 byte.
     */
    private void checkArDoContent(byte[] buf, short ofs, short end) {
        while (ofs < end) {
            byte tag = buf[ofs];
            if ((byte) (tag & 0x1F) == (byte) 0x1F) {
                // multi-byte tags are not used in AR-DO
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            short value = readTLV(buf, ofs, end, tag);
            short len = state[STATE_TLV_LEN];
            if (tag == TAG_APDU_AR_DO) {
                if (len == 1) {
                    if (buf[value] != 0 && buf[value] != 1) {
                        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                    }
                } else if (len == 0 || (short) (len % 8) != 0) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
            } else if (tag == TAG_NFC_AR_DO) {
                if (len != 1 || (buf[value] != 0 && buf[value] != 1)) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
            }
            ofs = (short) (value + len);
        }
    }
}
