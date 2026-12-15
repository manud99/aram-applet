package fr.bmartel.aram;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import javacard.framework.AID;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.runner.RunWith;
import org.junit.runners.Suite;
import org.junit.runners.Suite.SuiteClasses;

import javax.smartcardio.*;
import javax.smartcardio.CardTerminals.State;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

@RunWith(Suite.class)
@SuiteClasses({RuleEntryTest.class,
        AramTest.class,
        AramUtilsTest.class})
public class TestSuite {

    private final static String APPLET_AID = "A00000015141434C00";

    private static CardSimulator mSimulator;

    private static boolean mInitialized;

    private static Card mCard;

    /**
     * Connect to the first PC/SC reader with a card present.
     */
    private static Card initCard() throws CardException {
        TerminalFactory tf = TerminalFactory.getDefault();
        List<CardTerminal> readers = tf.terminals().list(State.CARD_PRESENT);
        if (readers.isEmpty()) {
            fail("No smart card readers with a card found");
        }
        CardTerminal reader = readers.get(0);
        System.out.println("# Using reader " + reader.getName());
        Card card = reader.connect("*");
        card.beginExclusive();
        return card;
    }

    @BeforeClass
    public static void setup() throws CardException {
        if (mInitialized) {
            return;
        }
        if (System.getProperty("testMode") != null && System.getProperty("testMode").equals("smartcard")) {
            mCard = initCard();
            CommandAPDU c = new CommandAPDU(AIDUtil.select(APPLET_AID));
            ResponseAPDU response = mCard.getBasicChannel().transmit(c);
            assertEquals(0x9000, response.getSW());
        } else {
            mSimulator = new CardSimulator();
            AID appletAID = AIDUtil.create(APPLET_AID);
            mSimulator.installApplet(appletAID, AccessRuleMaster.class);
            mSimulator.selectApplet(appletAID);
        }
        mInitialized = true;
    }

    public static Card getCard() {
        return mCard;
    }

    public static CardSimulator getSimulator() {
        return mSimulator;
    }

    @AfterClass
    public static void close() throws CardException {
        if (mCard != null) {
            mCard.endExclusive();
            mCard.disconnect(true);
            mCard = null;
        }
    }
}
