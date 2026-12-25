package com.example.demo.model;

@Entity
@Table(name = "sys_job")
public class SysJob {
    private Long jobId;
    private String jobName;
    private String invokeTarget;

    public Long getJobId() { return jobId; }
    public String getJobName() { return jobName; }
    public String getInvokeTarget() { return invokeTarget; }
}
