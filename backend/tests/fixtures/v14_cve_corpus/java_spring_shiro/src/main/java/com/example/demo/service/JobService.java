package com.example.demo.service;

import com.example.demo.mapper.SysJobMapper;
import com.example.demo.model.SysJob;
import java.util.List;

public class JobService {
    private SysJobMapper sysJobMapper;

    public int addJob(SysJob job) {
        return sysJobMapper.insertJob(job);
    }

    public void runScheduledJobs() throws Exception {
        List<SysJob> jobs = sysJobMapper.selectJobList();
        for (SysJob job : jobs) {
            String target = job.getInvokeTarget();
            Class.forName(target);
        }
    }
}
