import { relations } from 'drizzle-orm';
import {
  customType,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType() {
    return 'bytea';
  },
});

export const users = pgTable(
  'users',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    firebaseUid: text('firebase_uid').unique(),
    name: text('name').notNull(),
    email: text('email').notNull().unique(),
    passwordHash: text('password_hash'),
    role: text('role').notNull().default('USER'), // 'USER' | 'ADMIN'
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex('users_email_idx').on(table.email),
    index('users_role_idx').on(table.role),
  ]
);

export const sessions = pgTable(
  'sessions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    tokenHash: text('token_hash').notNull().unique(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    ipAddress: text('ip_address'),
    userAgent: text('user_agent'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('sessions_user_id_idx').on(table.userId),
    index('sessions_expires_at_idx').on(table.expiresAt),
  ]
);

export const passwordResetTokens = pgTable(
  'password_reset_tokens',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull().unique(),
    attemptCount: integer('attempt_count').notNull().default(0),
    verifiedAt: timestamp('verified_at', { withTimezone: true }),
    resetTokenHash: text('reset_token_hash'),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    usedAt: timestamp('used_at', { withTimezone: true }),
    ipAddress: text('ip_address'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('password_reset_tokens_user_id_idx').on(table.userId),
    index('password_reset_tokens_expires_at_idx').on(table.expiresAt),
    index('password_reset_tokens_reset_token_hash_idx').on(table.resetTokenHash),
  ]
);

export const documents = pgTable(
  'documents',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    ownerId: uuid('owner_id')
      .notNull()
      .references(() => users.id, { onDelete: 'restrict' }),
    title: text('title').notNull(),
    description: text('description').default('').notNull(),
    originalFilename: text('original_filename').notNull(),
    mimeType: text('mime_type').notNull(),
    extension: text('extension').notNull(),
    sizeBytes: integer('size_bytes').notNull(),
    storageKey: text('storage_key').notNull().unique(),
    storageProvider: text('storage_provider').notNull().default('postgres'), // 's3' | 'postgres' | 'local'
    contentSha256: text('content_sha256').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
  },
  (table) => [
    index('documents_owner_id_idx').on(table.ownerId),
    index('documents_deleted_at_idx').on(table.deletedAt),
  ]
);

export const documentBlobs = pgTable('document_blobs', {
  documentId: uuid('document_id')
    .primaryKey()
    .references(() => documents.id, { onDelete: 'restrict' }),
  content: bytea('content').notNull(),
  encryptionMode: text('encryption_mode').notNull().default('db_at_rest'), // 'aes-256-gcm' | 'db_at_rest'
  encryptionIv: text('encryption_iv'),
  encryptionAuthTag: text('encryption_auth_tag'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const permissions = pgTable(
  'permissions',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    documentId: uuid('document_id')
      .notNull()
      .references(() => documents.id, { onDelete: 'restrict' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'restrict' }),
    grantedBy: uuid('granted_by')
      .notNull()
      .references(() => users.id, { onDelete: 'restrict' }),
    permission: text('permission').notNull(), // 'VIEW' | 'DOWNLOAD'
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (table) => [
    uniqueIndex('permissions_doc_user_unique').on(table.documentId, table.userId),
    index('permissions_user_id_idx').on(table.userId),
    index('permissions_document_id_idx').on(table.documentId),
  ]
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    sequenceNumber: serial('sequence_number').notNull().unique(),
    actorUserId: uuid('actor_user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'restrict' }),
    action: text('action').notNull(), // 'LOGIN' | 'UPLOAD' | 'SHARE' | 'REVOKE' | 'VIEW' | 'DOWNLOAD' | 'DELETE'
    documentId: uuid('document_id').references(() => documents.id, {
      onDelete: 'restrict',
    }),
    targetUserId: uuid('target_user_id').references(() => users.id, {
      onDelete: 'restrict',
    }),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().default({}).notNull(),
    timestampIso: text('timestamp_iso').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    previousHash: text('previous_hash').notNull(),
    currentHash: text('current_hash').notNull().unique(),
  },
  (table) => [
    index('audit_logs_actor_idx').on(table.actorUserId),
    index('audit_logs_document_idx').on(table.documentId),
    index('audit_logs_action_idx').on(table.action),
    index('audit_logs_seq_idx').on(table.sequenceNumber),
  ]
);

export const usersRelations = relations(users, ({ many }) => ({
  documents: many(documents),
  sessions: many(sessions),
  passwordResetTokens: many(passwordResetTokens),
  permissions: many(permissions, { relationName: 'permissionTarget' }),
  grantedPermissions: many(permissions, { relationName: 'permissionGrantor' }),
  auditLogs: many(auditLogs, { relationName: 'auditActor' }),
}));

export const sessionsRelations = relations(sessions, ({ one }) => ({
  user: one(users, {
    fields: [sessions.userId],
    references: [users.id],
  }),
}));

export const passwordResetTokensRelations = relations(
  passwordResetTokens,
  ({ one }) => ({
    user: one(users, {
      fields: [passwordResetTokens.userId],
      references: [users.id],
    }),
  })
);

export const documentsRelations = relations(documents, ({ one, many }) => ({
  owner: one(users, {
    fields: [documents.ownerId],
    references: [users.id],
  }),
  permissions: many(permissions),
  auditLogs: many(auditLogs),
  blob: one(documentBlobs, {
    fields: [documents.id],
    references: [documentBlobs.documentId],
  }),
}));

export const permissionsRelations = relations(permissions, ({ one }) => ({
  document: one(documents, {
    fields: [permissions.documentId],
    references: [documents.id],
  }),
  user: one(users, {
    fields: [permissions.userId],
    references: [users.id],
    relationName: 'permissionTarget',
  }),
  grantor: one(users, {
    fields: [permissions.grantedBy],
    references: [users.id],
    relationName: 'permissionGrantor',
  }),
}));

export const auditLogsRelations = relations(auditLogs, ({ one }) => ({
  actor: one(users, {
    fields: [auditLogs.actorUserId],
    references: [users.id],
    relationName: 'auditActor',
  }),
  targetUser: one(users, {
    fields: [auditLogs.targetUserId],
    references: [users.id],
  }),
  document: one(documents, {
    fields: [auditLogs.documentId],
    references: [documents.id],
  }),
}));

export type User = typeof users.$inferSelect;
export type Session = typeof sessions.$inferSelect;
export type PasswordResetTokenRecord = typeof passwordResetTokens.$inferSelect;
export type DocumentRecord = typeof documents.$inferSelect;
export type PermissionRecord = typeof permissions.$inferSelect;
export type AuditLogRecord = typeof auditLogs.$inferSelect;
