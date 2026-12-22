<?php
function wirehound_services()
{
    return [[
        'name' => 'wirehound',
        'description' => gettext('Wirehound'),
        'pidfile' => '/var/run/wirehound/service.pid',
        'configd' => [
            'start' => ['wirehound start'],
            'stop' => ['wirehound stop'],
            'restart' => ['wirehound restart'],
        ],
    ]];
}
