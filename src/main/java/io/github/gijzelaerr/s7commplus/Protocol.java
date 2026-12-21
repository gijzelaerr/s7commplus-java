package io.github.gijzelaerr.s7commplus;

/** S7CommPlus constants, from s7commplus {@code protocol.py}. */
public final class Protocol {
    private Protocol() {}

    public static final int PROTOCOL_ID = 0x72;

    public static final int V1 = 0x01;
    public static final int V2 = 0x02;
    public static final int V3 = 0x03;
    public static final int SYSTEM_EVENT = 0xfe;

    public static final int OPCODE_REQUEST = 0x31;
    public static final int OPCODE_RESPONSE = 0x32;
    public static final int OPCODE_NOTIFICATION = 0x33;
    public static final int OPCODE_RESPONSE2 = 0x02;

    /** Function codes. */
    public static final class Function {
        private Function() {}

        public static final int ERROR = 0x04b1;
        public static final int EXPLORE = 0x04bb;
        public static final int CREATE_OBJECT = 0x04ca;
        public static final int DELETE_OBJECT = 0x04d4;
        public static final int SET_VARIABLE = 0x04f2;
        public static final int GET_VARIABLE = 0x04fc;
        public static final int ADD_LINK = 0x0506;
        public static final int REMOVE_LINK = 0x051a;
        public static final int GET_LINK = 0x0524;
        public static final int NOTIFY = 0x052e;
        public static final int SET_MULTI_VARIABLES = 0x0542;
        public static final int GET_MULTI_VARIABLES = 0x054c;
        public static final int BEGIN_SEQUENCE = 0x0556;
        public static final int END_SEQUENCE = 0x0560;
        public static final int INVOKE = 0x056b;
        public static final int SET_VAR_SUBSTREAMED = 0x057c;
        public static final int GET_VAR_SUBSTREAMED = 0x0586;
        public static final int GET_VARIABLES_ADDRESS = 0x0590;
        public static final int ABORT = 0x059a;
        public static final int ERROR2 = 0x05a9;
        public static final int INIT_SSL = 0x05b3;

        /** The functions whose requests count on the read IntegrityId. */
        static boolean isRead(int function) {
            return function == GET_MULTI_VARIABLES || function == EXPLORE || function == GET_VAR_SUBSTREAMED
                    || function == GET_LINK || function == GET_VARIABLE || function == GET_VARIABLES_ADDRESS;
        }

        /** The functions sent with transport flags {@code 0x34}; the others use {@code 0x36}. */
        static boolean usesFlags34(int function) {
            return function == DELETE_OBJECT || function == EXPLORE || function == GET_MULTI_VARIABLES
                    || function == GET_VAR_SUBSTREAMED || function == SET_MULTI_VARIABLES || function == SET_VARIABLE;
        }
    }

    /** Element tags of the object tree. */
    public static final class Element {
        private Element() {}

        public static final int START_OF_OBJECT = 0xa1;
        public static final int TERMINATING_OBJECT = 0xa2;
        public static final int ATTRIBUTE = 0xa3;
        public static final int RELATION = 0xa4;
    }

    /** Well-known object, class and attribute ids (s7commplus {@code ObjectId} and {@code Ids}). */
    public static final class Ids {
        private Ids() {}

        public static final long GET_NEW_RID_ON_SERVER = 211;
        public static final long CLASS_SUBSCRIPTIONS = 255;
        public static final long CLASS_SUBSCRIPTION = 1001;
        public static final long SUBSCRIPTION_MISSED_SENDINGS = 1002;
        public static final long SUBSCRIPTION_SUBSYSTEM_ERROR = 1003;
        public static final long SUBSCRIPTION_ROUTE_MODE = 1040;
        public static final long SUBSCRIPTION_ACTIVE = 1041;
        public static final long SUBSCRIPTION_REFERENCE_LIST = 1048;
        public static final long SUBSCRIPTION_CYCLE_TIME = 1049;
        public static final long SUBSCRIPTION_DISABLED = 1051;
        public static final long SUBSCRIPTION_COUNT = 1052;
        public static final long SUBSCRIPTION_CREDIT_LIMIT = 1053;
        public static final long SUBSCRIPTION_TICKS = 1054;
        public static final long SUBSCRIPTION_FUNCTION_CLASS_ID = 1082;
        public static final long OBJECT_SERVER_SESSION_CONTAINER = 285;
        public static final long CLASS_SERVER_SESSION = 287;
        public static final long OBJECT_NULL_SERVER_SESSION = 288;
        public static final long SERVER_SESSION_CLIENT_RID = 300;
        public static final long SERVER_SESSION_VERSION = 306;
        public static final long OBJECT_VARIABLE_TYPE_NAME = 233;

        public static final long DB_VALUE_ACTUAL = 2550;
        public static final long CONTROLLER_AREA_VALUE_ACTUAL = 3736;
        public static final long OBJECT_QUALIFIER = 1256;
        public static final long PARENT_RID = 1257;
        public static final long COMPOSITION_AID = 1258;
        public static final long KEY_QUALIFIER = 1259;
        public static final long LID_OMS_STB_CLASSIC_BLOB = 3;
        public static final long DB_ACCESS_AREA_BASE = 0x8a0e0000L;

        public static final long NATIVE_THE_I_AREA_RID = 80;
        public static final long NATIVE_THE_Q_AREA_RID = 81;
        public static final long NATIVE_THE_M_AREA_RID = 82;
        public static final long NATIVE_THE_S7_COUNTERS_RID = 83;
        public static final long NATIVE_THE_S7_TIMERS_RID = 84;
        public static final long NATIVE_THE_PLC_PROGRAM_RID = 3;
        public static final long OBJECT_OMS_TYPE_INFO_CONTAINER = 537;
        public static final long NATIVE_THE_CPU_EXEC_UNIT_RID = 52;

        public static final long BLOCK_BLOCK_NUMBER = 0x9d9;
        public static final long DB_CLASS_RID = 2574;
        /** ClassId of a technology object's data block, such as a SpeedAxis (DB 333 of a CPU 1512SP F-1 PN FW V4.1.6). */
        public static final long TECHNOLOGY_OBJECT_CLASS_RID = 4600;
        public static final long EFFECTIVE_PROTECTION_LEVEL = 1842;
        public static final long SERVER_SESSION_REQUEST = 303;
        public static final long SERVER_SESSION_RESPONSE = 304;
        public static final long SESSION_SETUP_LEGITIMATION = 1830;
        public static final long STRUCT_SECURITY_KEY = 1800;
        public static final long SECURITY_KEY_ID = 1825;
        public static final long LEGITIMATE = 1846;
    }
}
