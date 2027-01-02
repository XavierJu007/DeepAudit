import type { MemberCandidate, MemberRole, ProjectMember } from "@/shared/types";
import { apiClient } from "./serverClient";

export async function getProjectMembers(projectId: string) {
  return (await apiClient.get<ProjectMember[]>(`/projects/${encodeURIComponent(projectId)}/members`)).data;
}

export async function getMemberCandidates(projectId: string, q: string) {
  return (await apiClient.get<MemberCandidate[]>(`/projects/${encodeURIComponent(projectId)}/member-candidates`, {
    params: { q, limit: 10 },
  })).data;
}

export async function addProjectMember(projectId: string, input: { role: MemberRole } & ({ user_id: string } | { email: string })) {
  return (await apiClient.post<ProjectMember>(`/projects/${encodeURIComponent(projectId)}/members`, input)).data;
}

export async function updateProjectMember(projectId: string, memberId: string, input: { role?: MemberRole; permissions?: string }) {
  return (await apiClient.put<ProjectMember>(`/projects/${encodeURIComponent(projectId)}/members/${encodeURIComponent(memberId)}`, input)).data;
}

export async function removeProjectMember(projectId: string, memberId: string) {
  return (await apiClient.delete<{ message: string }>(`/projects/${encodeURIComponent(projectId)}/members/${encodeURIComponent(memberId)}`)).data;
}
