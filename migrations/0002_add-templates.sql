create table if not exists templates
(
    id           uuid primary key,
    name         text                   not null,
    query        text                   not null,
    last_updated datetime with timezone not null,
    user_id      integer                not null,
    foreign key (user_id) references users (id)
);
