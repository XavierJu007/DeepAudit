import { type GraphQLContext, requireRole } from "./auth";
import { getItemById, type ItemRecord, updateItemName } from "./repositories/itemRepo";

export const resolvers = {
  Query: {
    health: (): string => "ok",
    getItem: async (
      _parent: unknown,
      args: { id: string },
      context: GraphQLContext,
    ): Promise<ItemRecord | null> => {
      if (!context.user) {
        throw new Error("Unauthorized");
      }
      requireRole(context, "reader");
      return getItemById(args.id);
    },
  },
  Mutation: {
    updateItemName: async (
      _parent: unknown,
      args: { id: string; name: string },
      context: GraphQLContext,
    ): Promise<ItemRecord | null> => {
      if (!context.user) {
        throw new Error("Unauthorized");
      }
      requireRole(context, "editor");
      return updateItemName(args.id, args.name);
    },
  },
};
