import { pool } from "./db";
import { findOrderNotesByTerm, recordAccountAudit } from "./repositories/accountRepo";

interface SearchArgs {
  term: string;
}

interface DeleteAccountArgs {
  accountId: string;
}

interface UpdateOrderNoteArgs {
  orderId: string;
  note: string;
}

export const resolvers = {
  Query: {
    health: (): string => "ok",
    searchOrderNotes: async (_parent: unknown, args: SearchArgs) => {
      return findOrderNotesByTerm(args.term);
    },
  },
  Mutation: {
    deleteAccount: async (_parent: unknown, args: DeleteAccountArgs) => {
      await pool.query(`DELETE FROM accounts WHERE id = '${args.accountId}'`);
      await recordAccountAudit(args.accountId, "deleted");
      return true;
    },
    updateOrderNote: async (_parent: unknown, args: UpdateOrderNoteArgs) => {
      await pool.query(
        `UPDATE order_notes SET note = '${args.note}' WHERE id = '${args.orderId}'`,
      );
      return true;
    },
  },
};
