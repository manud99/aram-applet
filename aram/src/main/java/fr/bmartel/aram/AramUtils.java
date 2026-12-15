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

/**
 * Functions used to generate ARAM data objects from a Rule Entry object, from Global Platform spec : Secure Element Access Control Version 1.0.
 * <p>
 * All build functions write into a "window" of a virtual output stream: a byte at logical position {@code pos}
 * is written to {@code buf[pos - dataOffset]} only if {@code dataOffset <= pos < dataOffsetMax}. This is what
 * allows GET DATA [ALL] / [NEXT] to stream an arbitrary number of rules through the APDU buffer without a
 * dedicated RAM buffer. Use {@link #refArDoSize} / {@link #arDoSize} to get the encoded length of an object without
 * writing it.
 * <p>
 * Lengths are BER-TLV encoded: short form for 0..127, {@code 0x81 xx} for 128..255.
 */
public class AramUtils {

    public final static byte TAG_REF_AR_DO = (byte) 0xE2;
    public final static byte TAG_REF_DO = (byte) 0xE1;
    public final static byte TAG_AR_DO = (byte) 0xE3;
    public final static byte TAG_AID_REF_DO = (byte) 0x4F;
    public final static byte TAG_HASH_REF_DO = (byte) 0xC1;

    /**
     * Write a single byte into the output window.
     *
     * @return next logical position
     */
    static short putByte(short dataOffset, short dataOffsetMax, byte[] buf, short pos, byte value) {
        if (pos >= dataOffset && pos < dataOffsetMax) {
            buf[(short) (pos - dataOffset)] = value;
        }
        return (short) (pos + 1);
    }

    /**
     * Number of bytes needed to BER-encode a length (len must be < 256).
     */
    public static short lengthSize(short len) {
        return (len > (short) 0x7F) ? (short) 2 : (short) 1;
    }

    /**
     * Total size of a TLV with a 1-byte tag and a value of the given length.
     */
    public static short tlvSize(short len) {
        return (short) (1 + lengthSize(len) + len);
    }

    /**
     * Write a BER-TLV length (len must be < 256) into the output window.
     *
     * @return next logical position
     */
    public static short putLength(short dataOffset, short dataOffsetMax, byte[] buf, short pos, short len) {
        if (len > (short) 0x7F) {
            pos = putByte(dataOffset, dataOffsetMax, buf, pos, (byte) 0x81);
        }
        return putByte(dataOffset, dataOffsetMax, buf, pos, (byte) len);
    }

    private static short putHeader(short dataOffset, short dataOffsetMax, byte[] buf, short pos, byte tag, short len) {
        pos = putByte(dataOffset, dataOffsetMax, buf, pos, tag);
        return putLength(dataOffset, dataOffsetMax, buf, pos, len);
    }

    /**
     * Length of the value of the REF-DO of this entry (AID-REF-DO + Hash-REF-DO).
     */
    static short refDoValueLength(RuleEntry entry) {
        return (short) (tlvSize(entry.getAidLength()) + tlvSize(entry.getHashLength()));
    }

    /**
     * Length of the value of the REF-AR-DO of this entry (REF-DO + AR-DO).
     */
    static short refArDoValueLength(RuleEntry entry) {
        return (short) (tlvSize(refDoValueLength(entry)) + tlvSize(entry.getRuleLength()));
    }

    /**
     * Total encoded size of the REF-AR-DO of this entry (tag + length + value), as written by {@link #buildRefArDo}.
     */
    public static short refArDoSize(RuleEntry entry) {
        return tlvSize(refArDoValueLength(entry));
    }

    /**
     * Total encoded size of the AR-DO of this entry (tag + length + value), as written by {@link #buildArDo}.
     */
    public static short arDoSize(RuleEntry entry) {
        return tlvSize(entry.getRuleLength());
    }

    /**
     * Convert a RuleEntry object to a REF-AR-DO data object.
     * <p>
     * reference : Secure Element Access control spec p46
     *
     * @param dataOffset    start of the output window
     * @param dataOffsetMax end of the output window (exclusive)
     * @param buf           apdu buffer
     * @param ofs           logical offset at which this object starts
     * @param entry         rule entry
     * @return total length of REF-AR-DO (tag + length + value)
     */
    public static short buildRefArDo(short dataOffset, short dataOffsetMax, byte[] buf, short ofs, RuleEntry entry) {
        short pos = putHeader(dataOffset, dataOffsetMax, buf, ofs, TAG_REF_AR_DO, refArDoValueLength(entry));
        pos += buildRefDo(dataOffset, dataOffsetMax, buf, pos, entry);
        pos += buildArDo(dataOffset, dataOffsetMax, buf, pos, entry);
        return (short) (pos - ofs);
    }

    /**
     * Convert a RuleEntry object to a REF-DO data object.
     * <p>
     * reference : Secure Element Access control spec p46
     *
     * @return total length of REF-DO (tag + length + value)
     */
    public static short buildRefDo(short dataOffset, short dataOffsetMax, byte[] buf, short ofs, RuleEntry entry) {
        short pos = putHeader(dataOffset, dataOffsetMax, buf, ofs, TAG_REF_DO, refDoValueLength(entry));
        pos += buildAidRefDo(dataOffset, dataOffsetMax, buf, pos, entry);
        pos += buildHashRefDo(dataOffset, dataOffsetMax, buf, pos, entry);
        return (short) (pos - ofs);
    }

    /**
     * Convert a RuleEntry object to a AR-DO data object.
     * <p>
     * reference : Secure Element Access control spec p47
     *
     * @return total length of AR-DO (tag + length + value)
     */
    public static short buildArDo(short dataOffset, short dataOffsetMax, byte[] buf, short ofs, RuleEntry entry) {
        short pos = putHeader(dataOffset, dataOffsetMax, buf, ofs, TAG_AR_DO, entry.getRuleLength());
        pos = entry.getRule(buf, pos, dataOffset, dataOffsetMax);
        return (short) (pos - ofs);
    }

    /**
     * Convert a RuleEntry object to a AID-REF-DO data object.
     * <p>
     * reference : Secure Element Access control spec p45
     *
     * @return total length of AID-REF-DO (tag + length + value)
     */
    public static short buildAidRefDo(short dataOffset, short dataOffsetMax, byte[] buf, short ofs, RuleEntry entry) {
        short pos = putHeader(dataOffset, dataOffsetMax, buf, ofs, TAG_AID_REF_DO, entry.getAidLength());
        pos = entry.getAid(buf, pos, dataOffset, dataOffsetMax);
        return (short) (pos - ofs);
    }

    /**
     * Convert a RuleEntry object to a Hash-REF-DO data object.
     * <p>
     * reference : Secure Element Access control spec p46
     *
     * @return total length of Hash-REF-DO (tag + length + value)
     */
    public static short buildHashRefDo(short dataOffset, short dataOffsetMax, byte[] buf, short ofs, RuleEntry entry) {
        short pos = putHeader(dataOffset, dataOffsetMax, buf, ofs, TAG_HASH_REF_DO, entry.getHashLength());
        pos = entry.getHash(buf, pos, dataOffset, dataOffsetMax);
        return (short) (pos - ofs);
    }
}
