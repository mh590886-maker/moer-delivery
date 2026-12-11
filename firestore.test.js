const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const SUPER_ADMIN_UID = "ckxTLqNUDKSv7xPHjP62mYfkTzO2";
const ALICE_UID = "alice_member_1";
const BOB_UID = "bob_member_2";
const ADMIN_UID = "promoted_admin_1";
const ORG_ID = "mor_delivery_default";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function pastDate(msOffset = 5000) {
  return new Date(Date.now() - msOffset);
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated users cannot read or write any collection", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("deliveries").get());
  await assertFails(unauthDb.collection("notices").get());
  await assertFails(unauthDb.collection("finance_entries").get());
  await assertFails(
    unauthDb.collection("deliveries").doc("d1").set({
      userId: ALICE_UID,
      organizationId: ORG_ID,
      serviceType: "parcel",
      customerName: "Test User",
      phone: "+8801712345678",
      district: "Dhaka",
      area: "Dhanmondi",
      address: "House #12, Road #4",
      deliveryOption: "Delivery",
      weight: "1.5 kg",
      exchange: false,
      status: "pending",
      createdAt: pastDate(),
      updatedAt: pastDate(),
    })
  );
});

test("Member registration enforces role=member and blocks privilege escalation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const created = pastDate(10000);

  // Self-assigning admin role must fail
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      name: "Alice Rahman",
      email: "alice@example.com",
      phone: "+8801712345678",
      organizationId: ORG_ID,
      role: "admin",
      permissions: [],
      status: "active",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Valid member profile creation succeeds
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set({
      userId: ALICE_UID,
      name: "Alice Rahman",
      email: "alice@example.com",
      phone: "+8801712345678",
      organizationId: ORG_ID,
      role: "member",
      permissions: [],
      status: "active",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Member can update name/phone/photoURL
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      name: "Alice K. Rahman",
      photoURL: "https://cdn.example.com/alice.jpg",
      updatedAt: pastDate(1000),
    })
  );

  // Member CANNOT escalate role, permissions, or organizationId
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      role: "admin",
      updatedAt: pastDate(500),
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      permissions: ["manage_finance"],
      updatedAt: pastDate(500),
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      organizationId: "other_org",
      updatedAt: pastDate(500),
    })
  );

  // Cross-user PII read is denied
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  await assertFails(bobDb.collection("users").doc(ALICE_UID).get());
});

test("Super Admin can promote/demote Admins and manage roles", async () => {
  const created = pastDate(10000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("users").doc(ADMIN_UID).set({
      userId: ADMIN_UID,
      name: "Admin User",
      email: "admin@example.com",
      phone: "+8801812345678",
      organizationId: ORG_ID,
      role: "member",
      permissions: [],
      status: "active",
      createdAt: created,
      updatedAt: created,
    });
  });

  const superAdminDb = testEnv.authenticatedContext(SUPER_ADMIN_UID).firestore();
  await assertSucceeds(
    superAdminDb.collection("users").doc(ADMIN_UID).update({
      role: "admin",
      permissions: ["manage_deliveries", "manage_finance", "manage_notices"],
      updatedAt: pastDate(1000),
    })
  );
  await assertSucceeds(
    superAdminDb.collection("admins").doc(ADMIN_UID).set({
      userId: ADMIN_UID,
      organizationId: ORG_ID,
      grantedBy: SUPER_ADMIN_UID,
      createdAt: pastDate(1000),
    })
  );

  // Normal member cannot write to /admins
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  await assertFails(
    aliceDb.collection("admins").doc(ALICE_UID).set({
      userId: ALICE_UID,
      organizationId: ORG_ID,
      grantedBy: SUPER_ADMIN_UID,
      createdAt: pastDate(1000),
    })
  );
});

test("Parcel and Food Fast Delivery creation, query alignment, and status update rules", async () => {
  const created = pastDate(10000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("admins").doc(ADMIN_UID).set({
      userId: ADMIN_UID,
      organizationId: ORG_ID,
      grantedBy: SUPER_ADMIN_UID,
      createdAt: created,
    });
  });

  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const adminDb = testEnv.authenticatedContext(ADMIN_UID).firestore();

  // Valid Parcel create (matches Kotlin map payload, no id field)
  await assertSucceeds(
    aliceDb.collection("deliveries").doc("parcel_1").set({
      userId: ALICE_UID,
      organizationId: ORG_ID,
      serviceType: "parcel",
      customerName: "Karim Uddin",
      phone: "+8801712345678",
      district: "Dhaka",
      area: "Dhanmondi",
      address: "House #12, Road #4",
      deliveryOption: "Super Fast",
      codAmount: 1250,
      weight: "1.5 kg",
      exchange: true,
      notes: "Call before arrival",
      status: "pending",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Valid Food Fast Delivery create
  await assertSucceeds(
    aliceDb.collection("deliveries").doc("food_1").set({
      userId: ALICE_UID,
      organizationId: ORG_ID,
      serviceType: "food",
      customerName: "Nadia Islam",
      phone: "+8801912345678",
      district: "Dhaka",
      area: "Banani",
      address: "Road 11, Block F",
      deliveryOption: "Super Fast",
      codAmount: 850,
      restaurantName: "Spice Kitchen",
      foodItemQuantity: "2x Kacchi Biryani",
      immediateDelivery: false,
      status: "pending",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Negative codAmount must fail
  await assertFails(
    aliceDb.collection("deliveries").doc("parcel_neg_cod").set({
      userId: ALICE_UID,
      organizationId: ORG_ID,
      serviceType: "parcel",
      customerName: "Karim",
      phone: "+8801712345678",
      district: "Dhaka",
      area: "Dhanmondi",
      address: "House #12",
      deliveryOption: "Delivery",
      codAmount: -50,
      weight: "1 kg",
      exchange: false,
      status: "pending",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Invalid delivery option must fail
  await assertFails(
    aliceDb.collection("deliveries").doc("parcel_bad").set({
      userId: ALICE_UID,
      organizationId: ORG_ID,
      serviceType: "parcel",
      customerName: "Karim",
      phone: "+8801712345678",
      district: "Dhaka",
      area: "Dhanmondi",
      address: "House #12",
      deliveryOption: "Courier",
      codAmount: 100,
      weight: "1 kg",
      exchange: false,
      status: "pending",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Member scoped query succeeds; unfiltered query fails for normal member
  await assertSucceeds(
    aliceDb.collection("deliveries").where("userId", "==", ALICE_UID).get()
  );
  await assertFails(aliceDb.collection("deliveries").get());

  // Cross-user access fails
  await assertFails(bobDb.collection("deliveries").doc("parcel_1").get());
  await assertFails(
    aliceDb.collection("deliveries").doc("parcel_1").update({
      status: "delivered",
      updatedAt: pastDate(500),
    })
  );

  // Admin can update status and list organization deliveries
  await assertSucceeds(
    adminDb.collection("deliveries").where("organizationId", "==", ORG_ID).get()
  );
  await assertSucceeds(
    adminDb.collection("deliveries").doc("parcel_1").update({
      status: "in_transit",
      updatedAt: pastDate(500),
    })
  );

  // Member can cancel their own pending request, but not once in_transit
  await assertSucceeds(
    aliceDb.collection("deliveries").doc("food_1").update({
      status: "cancelled",
      updatedAt: pastDate(400),
    })
  );
  await assertFails(
    aliceDb.collection("deliveries").doc("parcel_1").update({
      status: "cancelled",
      updatedAt: pastDate(400),
    })
  );
});

test("Finance entries & Notices are Admin-write only and readable by org members", async () => {
  const created = pastDate(10000);
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx.firestore().collection("admins").doc(ADMIN_UID).set({
      userId: ADMIN_UID,
      organizationId: ORG_ID,
      grantedBy: SUPER_ADMIN_UID,
      createdAt: created,
    });
  });

  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const adminDb = testEnv.authenticatedContext(ADMIN_UID).firestore();

  // Member cannot create finance entry or notice
  await assertFails(
    aliceDb.collection("finance_entries").doc("fin_1").set({
      organizationId: ORG_ID,
      type: "contribution",
      title: "Fake contribution",
      amount: 500,
      createdBy: ALICE_UID,
      createdAt: created,
      updatedAt: created,
    })
  );
  await assertFails(
    aliceDb.collection("notices").doc("not_1").set({
      organizationId: ORG_ID,
      title: "Fake notice",
      body: "Body",
      priority: "normal",
      authorId: ALICE_UID,
      authorName: "Alice",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Admin can create both
  await assertSucceeds(
    adminDb.collection("finance_entries").doc("fin_1").set({
      organizationId: ORG_ID,
      type: "contribution",
      title: "Monthly Fund",
      amount: 2500,
      createdBy: ADMIN_UID,
      createdAt: created,
      updatedAt: created,
    })
  );
  await assertSucceeds(
    adminDb.collection("notices").doc("not_1").set({
      organizationId: ORG_ID,
      title: "Service Schedule",
      body: "Same-day food fast delivery active.",
      priority: "important",
      authorId: ADMIN_UID,
      authorName: "Admin",
      createdAt: created,
      updatedAt: created,
    })
  );

  // Members can read filtered by organizationId
  await assertSucceeds(
    aliceDb.collection("finance_entries").where("organizationId", "==", ORG_ID).get()
  );
  await assertSucceeds(
    aliceDb.collection("notices").where("organizationId", "==", ORG_ID).get()
  );
});

test("One-to-one messaging restricts read/write strictly to conversation participants", async () => {
  const created = pastDate(10000);
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const outsiderDb = testEnv.authenticatedContext("outsider_99").firestore();

  const convId = `${ALICE_UID}_${BOB_UID}`;
  const participants = [ALICE_UID, BOB_UID];

  await assertSucceeds(
    aliceDb.collection("conversations").doc(convId).set({
      organizationId: ORG_ID,
      participantUids: participants,
      participantNames: { [ALICE_UID]: "Alice", [BOB_UID]: "Bob" },
      lastMessage: "Hello Bob",
      lastSenderId: ALICE_UID,
      lastMessageAt: created,
      createdAt: created,
      updatedAt: created,
    })
  );

  await assertSucceeds(
    aliceDb
      .collection("conversations")
      .doc(convId)
      .collection("messages")
      .doc("msg_1")
      .set({
        participantUids: participants,
        senderId: ALICE_UID,
        text: "Hello Bob",
        seen: false,
        createdAt: created,
      })
  );

  // Recipient Bob can read and mark seen=true
  await assertSucceeds(
    bobDb
      .collection("conversations")
      .doc(convId)
      .collection("messages")
      .where("participantUids", "array-contains", BOB_UID)
      .get()
  );
  await assertSucceeds(
    bobDb
      .collection("conversations")
      .doc(convId)
      .collection("messages")
      .doc("msg_1")
      .update({ seen: true })
  );

  // Outsider cannot read or write conversation or messages
  await assertFails(outsiderDb.collection("conversations").doc(convId).get());
  await assertFails(
    outsiderDb
      .collection("conversations")
      .doc(convId)
      .collection("messages")
      .doc("msg_1")
      .get()
  );
  await assertFails(
    outsiderDb
      .collection("conversations")
      .doc(convId)
      .collection("messages")
      .doc("msg_2")
      .set({
        participantUids: [ALICE_UID, "outsider_99"],
        senderId: "outsider_99",
        text: "Intruder",
        seen: false,
        createdAt: pastDate(500),
      })
  );
});
