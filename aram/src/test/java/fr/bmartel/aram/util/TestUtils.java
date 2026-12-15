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
package fr.bmartel.aram.util;

import fr.bmartel.aram.AccessRuleMaster;
import fr.bmartel.aram.JavaCardTest;

import javax.smartcardio.CardException;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * Test utility functions.
 *
 * @author Bertrand Martel
 */
public class TestUtils {

    public static byte[] buildApdu(byte[] command, byte[] data) {
        byte[] apdu = new byte[command.length + data.length + 1];
        System.arraycopy(command, 0, apdu, 0, command.length);
        apdu[command.length] = (byte) data.length;
        System.arraycopy(data, 0, apdu, command.length + 1, data.length);
        return apdu;
    }

    public static void logData(byte[] data) {
        System.out.println(Arrays.toString(data));
    }

    public static int getInt(byte[] data) {
        return (((data[0] & 0xff) << 8) | (data[1] & 0xff));
    }

    public static byte[] getByte(int data) {
        byte[] out = ByteBuffer.allocate(4).putInt(data).array();
        return new byte[]{out[2], out[3]};
    }

    /**
     * Add n x 0x00 offset to a byte array (at the beginning)
     *
     * @param offset number of byte to set to 0x00 before the data
     * @param data   the data
     * @return byte array with offset before data
     */
    public static byte[] addOffset(short offset, byte[] data) {
        byte[] resp = new byte[data.length + offset];
        for (int i = 0; i < offset; i++) {
            resp[i] = 0x00;
        }
        System.arraycopy(resp, offset, data, 0, data.length);
        return resp;
    }

    public static byte[] concatByteArray(byte[]... data) {
        int length = 0;
        for (byte[] item : data) {
            length += item.length;
        }
        byte[] resp = new byte[length];
        int offset = 0;
        for (byte[] item : data) {
            System.arraycopy(item, 0, resp, offset, item.length);
            offset += item.length;
        }
        return resp;
    }

    /**
     * Get class field by reflection.
     *
     * @param object class
     * @param name   field name
     * @return field
     */
    public static Field getField(Class object, String name) {
        for (Field f : object.getDeclaredFields()) {
            f.setAccessible(true);
            if (f != null && f.getName().equals(name)) {
                return f;
            }
        }
        return null;
    }

    /**
     * Send command without expectedResponse.
     *
     * @param card
     * @param cmd
     * @param data
     * @param expectedSw
     * @return
     * @throws CardException
     */
    public static ResponseAPDU sendCmdBatch(JavaCardTest card, byte[] cmd, byte[] data, int expectedSw) throws CardException {
        return sendCmdBatch(card, cmd, data, expectedSw, null);
    }

    /**
     * Send command.
     *
     * @param card
     * @param cmd
     * @param data
     * @param expectedSw
     * @param expectedResponse
     * @return
     * @throws CardException
     */
    public static ResponseAPDU sendCmdBatch(JavaCardTest card, byte[] cmd, byte[] data, int expectedSw, byte[] expectedResponse) throws CardException {
        CommandAPDU commandAPDU = new CommandAPDU(TestUtils.buildApdu(cmd, data));
        System.out.println("> " + bin2hex(commandAPDU.getBytes()));
        ResponseAPDU response = card.transmitCommand(commandAPDU);
        System.out.println("< " + bin2hex(response.getBytes()));
        assertEquals(expectedSw, response.getSW());
        if (expectedResponse != null) {
            assertArrayEquals(expectedResponse, response.getData());
        }
        return response;
    }

    public static String bin2hex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    public static byte[] hex2bin(String hex) {
        hex = hex.replaceAll("[^0-9A-Fa-f]", "");
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    /**
     * BER-TLV encoding of a length.
     */
    public static byte[] berLength(int length) {
        if (length < 0x80) {
            return new byte[]{(byte) length};
        } else if (length <= 0xFF) {
            return new byte[]{(byte) 0x81, (byte) length};
        } else {
            return new byte[]{(byte) 0x82, (byte) (length >> 8), (byte) length};
        }
    }

    /**
     * Build a BER-TLV with a single byte tag.
     */
    public static byte[] tlv(int tag, byte[]... value) {
        byte[] v = concatByteArray(value);
        return concatByteArray(new byte[]{(byte) tag}, berLength(v.length), v);
    }

    /**
     * Full Response-ALL-REF-AR-DO stream (FF40 L data) for the given concatenated REF-AR-DOs.
     */
    public static byte[] getAllStream(byte[] data) {
        return concatByteArray(new byte[]{(byte) 0xFF, (byte) 0x40}, berLength(data.length), data);
    }

    /**
     * return the chunk of data expected in the response of GET DATA [ALL] (index 0) or of the index-th
     * GET DATA [NEXT], for the given concatenated REF-AR-DOs.
     *
     * @param index chunk index
     * @param resp  concatenated REF-AR-DOs
     * @return expected response data
     */
    public static byte[] checkList(int index, byte[] resp) {
        byte[] stream = getAllStream(resp);
        int start = index * AccessRuleMaster.APDU_CHUNK;
        int end = Math.min(start + AccessRuleMaster.APDU_CHUNK, stream.length);
        return Arrays.copyOfRange(stream, start, end);
    }

    /**
     * Number of chunks (GET ALL + GET NEXT) needed to retrieve the given concatenated REF-AR-DOs.
     */
    public static int chunkCount(byte[] resp) {
        int len = getAllStream(resp).length;
        return (len + AccessRuleMaster.APDU_CHUNK - 1) / AccessRuleMaster.APDU_CHUNK;
    }

    /**
     * Read all rules with GET DATA [ALL] + GET DATA [NEXT] and split them into REF-AR-DO TLVs.
     */
    public static List<byte[]> readAllRules(JavaCardTest card, byte[] cmdGetAll, byte[] cmdGetNext) throws CardException {
        ResponseAPDU response = card.transmitCommand(new CommandAPDU(buildApdu(cmdGetAll, new byte[]{})));
        assertEquals(0x9000, response.getSW());
        byte[] data = response.getData();
        // FF 40 + length
        int ofs = 2;
        int length = data[ofs++] & 0xFF;
        if (length == 0x81) {
            length = data[ofs++] & 0xFF;
        } else if (length == 0x82) {
            length = ((data[ofs] & 0xFF) << 8) | (data[ofs + 1] & 0xFF);
            ofs += 2;
        }
        byte[] stream = Arrays.copyOfRange(data, ofs, data.length);
        while (stream.length < length) {
            response = card.transmitCommand(new CommandAPDU(buildApdu(cmdGetNext, new byte[]{})));
            assertEquals(0x9000, response.getSW());
            stream = concatByteArray(stream, response.getData());
        }
        assertEquals(length, stream.length);

        List<byte[]> rules = new ArrayList<byte[]>();
        int i = 0;
        while (i < stream.length) {
            int start = i;
            i++; // tag E2
            int len = stream[i++] & 0xFF;
            if (len == 0x81) {
                len = stream[i++] & 0xFF;
            }
            i += len;
            rules.add(Arrays.copyOfRange(stream, start, i));
        }
        return rules;
    }
}
