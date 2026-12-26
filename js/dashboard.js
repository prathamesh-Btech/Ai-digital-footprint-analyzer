const trendCtx =
document.getElementById(
'trendChart'
);

new Chart(trendCtx,{

type:'line',

data:{

labels:[
'Jun 5',
'Jun 6',
'Jun 7',
'Jun 8',
'Jun 9'
],

datasets:[{

label:'Risk Score',

data:[
30,
55,
28,
67,
40
],

borderColor:'#00ffd5',

fill:false

}]
}

});

const pieCtx =
document.getElementById(
'pieChart'
);

new Chart(pieCtx,{

type:'doughnut',

data:{

labels:[
'Low',
'Medium',
'High'
],

datasets:[{

data:[
1,
1,
1
]

}]
}

});